"""Stage 4: takeover verdict for the dark subset only.

Two lanes, evaluated per dark target (NO_DNS, DANGLING_CNAME, DEAD_A_RECORD):
  A - RDAP_UNREGISTERED: the target's registrable domain is itself
      unregistered, so the whole domain is purchasable outright. Confidence
      high, and this takes priority over Lane B - it needs no manual
      confirmation, so it is checked first and short-circuits Lane B (and
      its GET) entirely when it hits.
  B - PROVIDER_FINGERPRINT: the final CNAME target matches a known hosting
      platform (darkhosts.platforms), optionally confirmed by one HTTP GET
      to that platform's own hostname matching its not-found body
      fingerprint. `platform` is populated whenever the CNAME matches a
      known host, claimable or not.

For a name that RESOLVES, Lane B asks platforms.json which of its two takeover
mechanisms applies (see darkhosts/platforms.py) and reads THAT field:
reached-by-CNAME asks `claim_custom_domain`, the-name-IS-the-slot asks
`claim_tenant_slot`. `false` is a clean negative; `null` is an unknown and is
graded as one, never silenced; `true` still needs the body confirmation before
anything is reported takeoverable.

DEAD_A_RECORD with neither lane confirming anything is a live IP that
merely refused every connection - takeoverable=false, confidence=low.

WHAT A VERDICT SAYS
-------------------
Every verdict carries two INDEPENDENT fields, plus two views over them:

  served    - what is on the slot: NOTHING / APP / UNKNOWN. Measured, from DNS
              and from bodies stage 2 already captured. Never an opinion.
  claimable - could somebody else take it: {"grade", "via"}, grade one of
              HIGH / MEDIUM / LOW / NO / UNKNOWN. Read from platforms.json and
              RDAP. Never an observation.
  review    - DERIVED (`_needs_review`): served UNKNOWN, or grade UNKNOWN.
              Both are questions a human can actually move - go look at what
              this thing serves, or go read the vendor's docs.

There is no `takeoverable` field. It was a single boolean answering both
questions at once, which is how "the slot is empty but nobody has established
whether this platform's freed slots return to the pool" and "somebody could
definitely claim this" became the same word. A consumer that wants the old
meaning asks for it directly - `served == "NOTHING" and grade == "HIGH"` - and
`is_claim()` below is that expression, named once so the four consumers cannot
drift apart. Removed rather than derived-and-emitted: a stored copy of a
derivable fact is what let the two questions merge in the first place.
"""
import asyncio
import datetime
import os
import re

import dns.asyncresolver
import httpx

from .. import config, rdap
from ..adapters import AWS_GENERIC_SUFFIXES, is_ephemeral_tunnel, provider_owned_suffix
from ..platforms import body_matches, match_cname, mechanism_value
from ..util_io import read_jsonl, read_stage, write_stage
from ..util_net import RegistryThrottle, TokenBucket, make_resolver, warn_if_no_nxdomain
from .s3_classify import host_dark_reason, is_ip_literal, target_id_for_capture

# Not a full public-suffix-list lookup (that needs tldextract, which this
# project deliberately doesn't depend on - see rdap.py). Good enough for the
# common ccTLD second-level shapes (co.uk, com.au, ...); anything more exotic
# falls back to the last two labels.
_MULTI_LABEL_SLDS = {"co", "com", "org", "net", "gov", "edu", "ac", "mil"}

# Provider reverse-DNS / wildcard hostnames: they belong to the hosting platform,
# embed the server IP, and are never a registrable-domain takeover. A dark target
# often carries one of these (an EC2 PTR that still resolves) alongside the
# deployer's own hostname that has gone NXDOMAIN — so the generic name must not
# out-vote the deployer's when picking which domain to RDAP, or stage 4 checks
# amazonaws.com (registered) and misses an abandoned customer domain.
_PROVIDER_GENERIC_SUFFIXES = AWS_GENERIC_SUFFIXES + (
    ".awsglobalaccelerator.com",
    ".googleusercontent.com",
    ".linodeusercontent.com",
    ".vultrusercontent.com",
    ".your-server.de",
    ".compute.hwclouds-dns.com",
    ".nip.io",
    ".sslip.io",
)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _is_provider_generic(host):
    return any(host.endswith(suffix) for suffix in _PROVIDER_GENERIC_SUFFIXES)


def _dark_hosts(host_dns):
    """Every candidate name on a target that is DNS-dark (buyable/claimable),
    provider-generic names excluded (their registrable domain — amazonaws.com,
    etc. — is registered and never a takeover). Returns [(host, dns, reason)]
    sorted, so each dark name is judged on its own instead of one being picked
    to represent — and mask — the rest.
    """
    dark = []
    for host, dns in host_dns.items():
        if is_ip_literal(host):
            continue  # a bare IP is not a buyable/claimable name
        if is_ephemeral_tunnel(host):
            continue  # a rotating tunnel lease, not a domain anyone lets lapse
        reason = host_dark_reason(dns)
        if reason and not _is_provider_generic(host):
            dark.append((host, dns, reason))
    return sorted(dark)


def _live_platform_hosts(host_dns):
    """Names that RESOLVE but sit on a platform pattern — the classic subdomain
    takeover the dark gate cannot see: app.example.com CNAME foo.vercel.app,
    the platform wildcard answers, and the tenant slot is unclaimed.

    Only names whose CNAME target matches a vendored pattern are returned. The
    alternative — every resolving name — would be 39,314 rows saying nothing.
    Direct tenant names (the name IS foo.workers.dev, no CNAME) are a THIRD
    population, gated separately behind DEGATE_DIRECT_TENANTS: they are a
    mechanism-B question, and checking one means a GET to a live host, which
    widens the footprint beyond "one GET per dark candidate".
    """
    out = []
    for host, dns in sorted(host_dns.items()):
        if is_ip_literal(host) or is_ephemeral_tunnel(host):
            continue
        if host_dark_reason(dns):
            continue  # the dark lane already owns it
        chain = dns.get("cname_chain") or []
        if not chain and not config.DEGATE_DIRECT_TENANTS:
            continue
        if match_cname(chain[-1] if chain else host):
            out.append((host, dns, None))
    return out


def _registrable_domain(host):
    labels = host.strip(".").split(".")
    if len(labels) < 2:
        return host
    if len(labels[-1]) == 2 and len(labels) >= 3 and labels[-2] in _MULTI_LABEL_SLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _load_host_dns(captures_path):
    """target_id -> {host: dns_result}, first capture seen per host."""
    by_target = {}
    for capture in read_jsonl(captures_path):
        host = capture.get("host")
        if host is None:
            continue
        hosts = by_target.setdefault(target_id_for_capture(capture), {})
        hosts.setdefault(host, capture["dns"])
    return by_target


# Statuses whose body is a transport-level artifact and says NOTHING about the
# tenant slot. 405/501 is the server refusing the METHOD (stage 2 probes each
# path with GET, POST and MODERN, and the non-GET attempts routinely draw an
# nginx "405 Not Allowed"); 502/503/504 is a gateway that never reached whatever
# is behind it. Either way no platform fingerprint matches, and _judge reads "no
# match" as "a real app is serving this name" - a clean negative at HIGH
# confidence on a name that may be wide open. That is a false negative in the
# dangerous direction, so such a body is not evidence and must not be used as any.
_UNUSABLE_STATUSES = frozenset((405, 501, 502, 503, 504))


def _load_host_evidence(captures_path):
    """host -> (body, http_status, occupied_elsewhere) from stage 2's captures
    FOR THAT HOST. The third slot is folded across ALL of the host's captures,
    not just the ranked pick; the first two describe the ranked pick alone, and
    are (None, None) for a host that is known occupied but has no usable body.

    The status rides along because occupancy turns on it: any coherent answer
    that is not a 404 proves an app is on the slot, and 404 is the one status a
    platform's not-found page shares with a deployed app's. See _is_occupied.

    The resolving lane's confirmation GET goes to the name under test, which is
    exactly the request stage 2 already made. Reusing the frozen body costs no
    request at all, which is the only reason the direct-tenant lane (1,040 names
    in the 08-22 arms) could be turned on without widening the footprint - and
    it makes the verdict reproducible, since the body is now contemporaneous
    with the DNS being judged rather than fetched live against frozen captures.

    Root is preferred because it is byte-for-byte the request _confirm_body
    would make. Any other path is still conclusive: a platform serving its
    unclaimed-slot page serves it for every path on that name, and a real app
    answering at all proves the slot is somebody's.

    A host with only unusable captures (see _UNUSABLE_STATUSES) and nothing
    proving occupancy is omitted entirely rather than answered with a body that
    cannot be read. _judge then falls through to what it already does with no
    body - a live GET where the mechanism is known true, review otherwise -
    instead of concluding "occupied".

    Only ever used for the resolving lane. A dark name's probe target is its
    CNAME target, which is not what these are keyed by.
    """
    _NONE = (False, False, False)
    best, rank_seen, mcp_seen, occupied = {}, {}, set(), set()
    for capture in read_jsonl(captures_path):
        host = (capture.get("host") or "").lower()
        body = capture.get("body_snippet")
        if not host:
            continue
        # Tracked across ALL captures for the host, not just the selected one:
        # a handshake at /mcp and the platform's not-found page at / would
        # otherwise let one name be judged vacant while stage 3 calls it
        # MCP_OPEN. Nothing served a live MCP server AND a vacant-slot page in
        # the 08-22 arms, but nothing prevented it either.
        if capture.get("tier") == "high" or '"jsonrpc"' in (body or ""):
            mcp_seen.add(host)
        # T36: occupancy is a question about the WHOLE host, like mcp_seen above,
        # not about the one capture the rank below selects. `best` exists to
        # supply a body to match a fingerprint against; that is a different job.
        # The unusable filter is load-bearing, not defensive - see the ranking
        # comment below: nginx's 405 on 9 github.io names is not an app.
        if (capture.get("http_status") not in _UNUSABLE_STATUSES
                and _is_occupied(body, capture.get("http_status"))):
            occupied.add(host)
        if not body:
            continue
        # USABILITY first, then method, then path. Stage 2 probes each path with
        # GET, POST and MODERN, and the non-GET attempts routinely draw a
        # transport-level refusal - nginx "405 Not Allowed" - that says nothing
        # about the tenant slot. Taking the first body at "/" picked that 405 for
        # 9 github.io names whose GET carried "There isn't a GitHub Pages site
        # here", and scored them "slot occupied" at HIGH confidence on a platform
        # whose claim_tenant_slot is True. Ranking by method alone still let a
        # GET that drew a 503 outrank a POST that drew a real page, so usability
        # has to sort above it. GET is also the method _confirm_body uses, so
        # this keeps the replacement faithful to the request it replaces.
        rank = (capture.get("http_status") not in _UNUSABLE_STATUSES,
                capture.get("method") == "GET",
                capture.get("path") == "/")
        if rank_seen.get(host, _NONE) >= rank and host in best:
            continue
        best[host], rank_seen[host] = (body, capture.get("http_status")), rank
    evidence = {host: ev + (host in mcp_seen or host in occupied,)
                for host, ev in best.items() if rank_seen[host][0]}
    # T36: a host whose only informative capture is a bodiless 401 never reaches
    # `best` at all, and one whose only usable capture is a 405 is filtered out
    # above - but either can still be known occupied. It has no body to match a
    # fingerprint against, which is exactly what (None, None, True) says.
    for host in occupied | mcp_seen:
        evidence.setdefault(host, (None, None, True))
    return evidence


async def _confirm_body(client, host, contact, bucket, throttle=None):
    """One GET, capped like stage 2's body_snippet. Returns None (never raises)
    on any connection failure - that just means the body lane can't confirm,
    not that the walk stops.

    WHICH host to pass is the whole question, and getting it wrong published 128
    false positives:

      dark lane      -> the CNAME TARGET. The name under test does not resolve,
                        so there is nothing to ask; the target IS the slot.
      resolving lane -> the NAME UNDER TEST. Its CNAME target is a shared
                        ingress (cname.vercel-dns.com serves every Vercel custom
                        domain), which answers "deployment could not be found"
                        for claimed and abandoned names alike. Only a request
                        carrying the name's own Host header makes the platform
                        say anything specific to it.
    """
    headers = {"User-Agent": config.user_agent_for(contact)}
    url = f"https://{host}/"
    try:
        async with (throttle.for_url(url) if throttle is not None else bucket):
            resp = await client.get(url, headers=headers)
    except Exception:
        return None, None
    body = bytes(resp.content or b"")[:2048]
    return body.decode("utf-8", errors="ignore"), getattr(resp, "status_code", None)


def _is_occupied(body, http_status, occupied_elsewhere=False):
    """Did something coherent answer for this name?

    An occupied slot is unclaimable under EVERY mechanism at once, so this
    settles a name without knowing anything about the platform. The judge only
    ever established it as a side effect of `not both_match`, which requires
    confirmation == "body" - so on the 15 vendored platforms with no fingerprint
    nothing asked, and 276 names that were demonstrably somebody's app went to a
    human instead.

    `occupied_elsewhere` is a force-occupied override carried by the evidence
    tuple: some OTHER capture for this same host already settled the question
    (an MCP handshake, or a coherent answer on a path the rank did not pick),
    and a not-found page on this one cannot unsay it.

    404 is deliberately NOT occupancy. It is the one status a platform's own
    not-found page shares with a deployed app's, and telling those apart is
    exactly what a body fingerprint is for. JSON-RPC overrides that: an MCP
    server answering 404 with a protocol error is still an app on the slot.
    """
    if occupied_elsewhere:
        return True
    # T36: no platform's vacant-slot page challenges for credentials, and an
    # MCP endpoint's 401 routinely carries no body at all, so the body test
    # below discards it. 403 is deliberately NOT included: a WAF or edge ACL in
    # front of a VACANT slot can answer 403, so it does not discriminate. Of the
    # 59 hosts carrying a 403 in the 08-24 arms only 20 carry a BODILESS one,
    # and all but one of those already resolve to occupied; the exception is
    # adobe-creativity.adobe.io, an ELB whose mechanisms are documented false -
    # which is the edge-ACL case this exclusion is about. So the rule would buy
    # exactly one row, and would be right for a reason nobody stated.
    if http_status == 401:
        return True
    if not body:
        return False
    if '"jsonrpc"' in body:
        return True
    return http_status is not None and http_status != 404


def _settled_negative(cname_chain, platform, mech):
    """Is every mechanism that could apply here documented as prevented?

    Then the name is answered without asking anything of it. Kept as one
    predicate because two places need it: the verdict below, and the decision
    not to spend a request reaching it.
    """
    applicable = _mechanisms(cname_chain, platform)
    # Graded strings, not booleans. `is not True` / `is False` silently stopped
    # discriminating when the mechanisms became grades - EVERY value is "not
    # True", so the first clause held for all platforms and the second for none,
    # and the predicate answered False everywhere. That spent a GET on names it
    # exists to answer for free.
    grades = [mech(m) for m in applicable]
    return (all(g not in ("HIGH", "MEDIUM", "LOW") for g in grades)
            and any(g == "NO" for g in grades))


def _mechanisms(cname_chain, platform):
    """Which of platforms.json's two takeover mechanisms can apply to a RESOLVING
    name, given how it reached the platform.

    The name IS the slot -> mechanism B only. There is no custom domain to attach.

    Reached by CNAME -> mechanism A always, and mechanism B too, because the
    target may itself be a tenant slot the victim can free. We do not try to
    tell a per-tenant target (myapp.vercel.app) from a shared ingress
    (cname.vercel-dns.com): guessing wrong in the cautious direction costs one
    GET, guessing wrong the other way loses a finding.

    EXCEPT when the platform's confirmation is `target_nxdomain`. That value is
    a statement that a freed slot STOPS RESOLVING - which makes the name dark,
    which hands it to the dark lane. Mechanism B on such a platform is therefore
    already covered, and considering it here only manufactures review rows for
    Elastic Beanstalk and the Azure family whose slots are demonstrably still
    occupied (their targets resolved, or we would not be in this lane).
    """
    if not cname_chain:
        return ("claim_tenant_slot",)
    if platform.get("target_nxdomain"):
        return ("claim_custom_domain",)
    return ("claim_custom_domain", "claim_tenant_slot")


# ---- TWO INDEPENDENT FIELDS, NOT ONE BOOLEAN -------------------------------
#
# `takeoverable` + `review` conflated two questions that have different
# evidence, different failure modes and different audiences:
#
#   served    - WHAT IS ON THE SLOT. Purely measured, from DNS and from bodies.
#               Never an opinion about platforms.json.
#   claimable - COULD SOMEBODY ELSE TAKE IT. Purely a reading of platforms.json
#               (and RDAP), never an observation.
#
# Splitting them makes "the slot is empty but nobody has established whether
# this platform's freed slots return to the pool" (a published answer, grade
# UNKNOWN/LOW) distinguishable from "we could not observe anything" (served
# UNKNOWN) - and only the second is a question a human re-reading the same HTTP
# body can move. `review` is now exactly the second one.

SERVED_NOTHING = "NOTHING"      # nothing is deployed on the name
SERVED_APP = "APP"              # something coherent answered for it
SERVED_UNKNOWN = "UNKNOWN"      # we could not observe what is on it

# HIGH > MEDIUM > LOW > UNKNOWN > NO. UNKNOWN deliberately outranks NO: the
# routes are scored INDEPENDENTLY, so one route being documented shut says
# nothing about another route nobody has researched. Ranking NO above UNKNOWN
# would let a closed door silence an open question - which is the exact shape of
# the bug that scored 23 dark .ts.net names as a confident negative.
_GRADE_RANK = {"NO": 0, "UNKNOWN": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4}
# Tie-break only. rdap first because it needs no platform data at all and no
# confirmation step; custom_domain before tenant_slot because it is the
# mechanism the arrival shape (a CNAME) directly evidences.
_VIA_RANK = {"rdap": 0, "custom_domain": 1, "tenant_slot": 2}

# Why a grade is UNKNOWN, in the data rather than in a reader's head. All three
# render as "unknown" to a human, and each is resolved by doing something
# different: read the vendor's docs once for a whole platform, research a
# platform nobody has vendored at all, or re-ask the registry about one name.
# Without this, "349 Cloudflare Workers rows" and "8 genuinely ambiguous names"
# arrive as the same bucket and a reviewer has to eyeball 675 rows to discover
# they were four questions. Same defect class as a caveat that lives only in
# prose: a rule nothing downstream can act on.
UNKNOWN_PLATFORM_UNRESEARCHED = "PLATFORM_UNRESEARCHED"
UNKNOWN_PLATFORM_UNVENDORED = "PLATFORM_UNVENDORED"
UNKNOWN_REGISTRY_INCONCLUSIVE = "REGISTRY_INCONCLUSIVE"

_NO_ROUTE = {"grade": "UNKNOWN", "via": None,
             "reason": UNKNOWN_PLATFORM_UNVENDORED}


def _rdap_route(rdap_status):
    """Grade for "the name is a registrable domain nobody holds", or None when
    the route does not apply (a tenant slot, or a name that resolves - neither
    is a registry question, and NOT_APPLICABLE/NOT_ASKED is how they say so)."""
    if rdap_status == rdap.UNREGISTERED:
        return "HIGH", None
    if rdap_status == rdap.REGISTERED:
        return "NO", None
    if rdap_status == rdap.INCONCLUSIVE:
        return "UNKNOWN", UNKNOWN_REGISTRY_INCONCLUSIVE
    return None, None


def _custom_domain_route(mech):
    """Mechanism A. The grade is READ, through the per-NAME accessor (Heroku's
    Review Apps carve-out lives in there). It is not computed from anything."""
    return _read_grade(mech("claim_custom_domain"))


def _tenant_slot_route(platform, mech, slot_host):
    """Mechanism B. One rule survives as code, because no per-platform value can
    express it: a name whose SLOT carries a platform-generated component is shut
    however reclaimable that platform's slots are in general - the attacker
    cannot request that name back. Azure App Service is the case, where
    <app>.azurewebsites.net is open and <app>-<hash>.<region>.azurewebsites.net
    is not, under one entry.

    `slot_host` is the name that IS the slot: the host itself for a direct
    tenant name, the final CNAME TARGET when a custom domain points at one.
    api.getcotrader.com is why - the custom domain carries no Azure shape at
    all, and cotraderapi-<hash>.centralus-01.azurewebsites.net carries all of it.

    Everything else is read. The grade used to be computed here from five
    platform fields (the tri-state, body_confirms_tenant_slot, slot_scope,
    slot_generated_pattern and confirmation), which meant the same answer was
    assembled differently in two places and nobody could see a platform's grade
    by reading its entry. Now the entry states it and the caveat says why.
    """
    pattern = platform.get("slot_generated_pattern")
    if pattern and re.search(pattern, (slot_host or "").lower()):
        return "NO", None
    return _read_grade(mech("claim_tenant_slot"))


# "Documented as possible", the graded successor to `mech(m) is True`. HIGH,
# MEDIUM and LOW all mean somebody could take the name; they differ in how
# strongly, not in whether. `is True` silently became a constant False when the
# mechanisms turned into strings, so this is a named predicate rather than an
# inline comparison - three call sites had already gone inert together.
_POSSIBLE = ("HIGH", "MEDIUM", "LOW")


def _possible(mech, cname_chain, platform):
    return any(mech(m) in _POSSIBLE for m in _mechanisms(cname_chain, platform))


def _read_grade(value):
    """A graded field out of platforms.json, plus the reason an UNKNOWN is one.

    UNKNOWN is the file's null contract: absence of research is never a
    negative. `None` still arrives from mechanism_value's Review-Apps carve-out,
    which reopens a documented answer.
    """
    if value in (None, "UNKNOWN"):
        return "UNKNOWN", UNKNOWN_PLATFORM_UNRESEARCHED
    return value, None


def _claimable(rdap_status, cname_chain, cname_platform, mech, slot_host):
    """`{"grade": ..., "via": ...}` - the highest grade any applicable route
    reached, and which route reached it.

    Scored INDEPENDENTLY and maxed, never short-circuited: a platform that
    documents `claim_custom_domain: false` has said nothing about whether its
    tenant slots are reclaimable, and the old single-mechanism read let the
    first answer stand for both.

    Which routes apply is `_mechanisms` - the same rule the verdict branches
    use, so the grade can never describe a mechanism the judge does not think
    is in play.
    """
    routes = []
    grade, reason = _rdap_route(rdap_status)
    if grade is not None:
        routes.append(("rdap", grade, reason))
    if cname_platform is not None:
        applicable = _mechanisms(cname_chain, cname_platform)
        if "claim_custom_domain" in applicable:
            routes.append(("custom_domain",) + _custom_domain_route(mech))
        if "claim_tenant_slot" in applicable:
            routes.append(("tenant_slot",)
                          + _tenant_slot_route(cname_platform, mech, slot_host))
    if not routes:
        # No route could even be scored - a provider-owned suffix with no
        # platforms.json row is the case. That is an open question, never a
        # negative: absence from that file means "not researched".
        return dict(_NO_ROUTE)
    via, grade, reason = max(
        routes, key=lambda r: (_GRADE_RANK[r[1]], -_VIA_RANK[r[0]]))
    # `reason` is only ever set on an UNKNOWN, and is carried by the route that
    # WON - so it explains the grade the row actually has, never a route that
    # lost. A graded answer needs no excuse.
    return {"grade": grade, "via": via, "reason": reason}


def _served(dark_reason, occupied_elsewhere, body, http_status, both_match):
    """WHAT IS ON THE SLOT. Measurement only.

    A dark name resolves to nothing, so nothing is deployed on it - that is what
    NO_DNS/DEAD_A_RECORD/DANGLING_CNAME mean and it needs no HTTP at all.

    For a resolving name, occupancy is settled FIRST and wins outright: if any
    usable capture for this host answered coherently (or the one confirmation
    GET did), an app is on the slot and a not-found page on some other path
    cannot unsay it. The two cannot actually collide today - every platform
    fallback body we hold is a 404 and `_is_occupied` refuses 404 - but the
    order is written out rather than left to that coincidence.
    """
    if dark_reason is not None:
        return SERVED_NOTHING
    if occupied_elsewhere or _is_occupied(body, http_status):
        return SERVED_APP
    if both_match:
        return SERVED_NOTHING
    return SERVED_UNKNOWN


def is_claim(verdict):
    """The old `takeoverable`, as an expression instead of a stored field.

    Stage 6, watch.py and freeze.py all need "is this a finding we would
    publish?", and that is a POLICY question about what clears our bar - not a
    fact about the host, which is why it no longer sits in the row. Named here
    so those consumers share one definition; the two axes it reads are the
    evidence, and this is only ever a view over them.

    The confirmation gate is not repeated here: `_claimable` already caps an
    unconfirmable platform at MEDIUM, so HIGH cannot mean "true on paper,
    unshowable in practice".
    """
    return (verdict.get("served") == SERVED_NOTHING
            and (verdict.get("claimable") or {}).get("grade") == "HIGH")


def _needs_review(served, claimable):
    """`review` - a question a human can actually move.

    Two shapes qualify, and a human moves each by doing something different:

      served UNKNOWN - we never observed what is on the slot. Go look.
      grade  UNKNOWN - nobody has established whether this platform's freed
                       slots return to the pool, or RDAP could not say who
                       holds the domain. Go read the docs, or ask the registry.

    A GRADED verdict - HIGH, MEDIUM, LOW or NO - is a published answer and does not
    belong in a queue - re-reading the same HTTP body cannot improve it. An
    UNKNOWN is the opposite: it is unresearched, and research is exactly what a
    human adds. This is the null contract the resolving lane has always
    enforced, now stated once for both axes instead of per-branch.
    """
    return served == SERVED_UNKNOWN or claimable["grade"] == "UNKNOWN"


# Every verdict `_judge` (and `_stub_lookup`) returns carries `reason`: which
# branch decided it. Two rows sharing a reason are answering the same
# question; two rows with the same confidence/review pair but different
# reasons are NOT the same finding - "the platform served its own vacancy
# page and cannot tell an empty account from a free slot" is nothing like
# "the fetch never landed" even though both can land on confidence=low,
# review=True. Kept here, once, next to the judge, so a consumer (a
# dashboard, T31) can enumerate the vocabulary without re-deriving the
# branch logic. Grouping by `reason` is a faithful partition of the verdicts:
# every return site below sets exactly one of these, and no two semantically
# distinct branches share a label.
REASONS = {
    "rdap_unregistered_domain":
        "the registrable domain is itself unregistered (RDAP 404) - purchasable outright",
    "resolving_name_occupied":
        "a resolving name answered coherently (a real app, or an MCP handshake) - no mechanism can claim an occupied slot",
    "resolving_mechanism_documented_false":
        "every mechanism that could apply to this resolving name is documented false in platforms.json",
    "resolving_fingerprint_mismatch":
        "the confirming GET returned 404 but not the platform's own not-found body - someone else's app, not a vacant slot",
    "resolving_mechanism_confirmed":
        "the platform's own not-found body confirmed this exact name and a mechanism for it is graded possible",
    "resolving_reclaim_undocumented":
        "the platform's not-found body confirmed this exact name, but nobody has documented whether a freed slot returns to the pool",
    "resolving_mechanism_unconfirmed":
        "the mechanism is undocumented (null), or true but unconfirmable from here - no fingerprint, the live GET is off, or the GET never landed",
    "dark_name_platform_match":
        "a dark (non-resolving) name's final CNAME target matches a known platform - takeoverable/confidence follow platforms.json's mechanism + confirmation fields",
    "provider_tenant_slot_unresearched":
        "the name sits under a provider-owned suffix with no platforms.json row - nobody has researched whether this provider's slots are claimable",
    "no_platform_match":
        "a dark name with no RDAP hit, no CNAME/platform match, and no provider suffix - nothing to go on",
    "dead_a_record_ip_literal":
        "the target's authority is a bare IP - there is no registrable domain to ask RDAP about",
    "dead_a_record_domain_registered":
        "the live-but-refusing-every-connection target's registrable domain is registered - a dead A record on a registered domain is not a takeover",
    "dead_a_record_contradiction_unregistered":
        "the target resolves to an A record while its registrable domain reads UNREGISTERED - self-contradictory, flagged rather than published",
    "dead_a_record_rdap_inconclusive":
        "the live-but-refusing-every-connection target's registrable domain could not be settled via RDAP (no service for its TLD, or the lookup failed)",
}


# --- capture-grain evidence rules -----------------------------------------
#
# Neither rule below runs inside this stage's own verdict lane (that lane
# never reads 02_captures.jsonl - it judges DNS and, at most, one fresh GET).
# They are stage 4's OWN pure rules nonetheless: _confirm_body always GETs a
# host's root path, so a rule that ranks a recorded capture by how closely it
# resembles that request - usable first, then GET, then root path - is what
# makes any OTHER reader's pick of "the discriminating capture" faithful to
# what this stage would itself have seen. The review console imports both
# functions rather than re-implementing them, so the two cannot drift apart.

# A capture whose status is one of these is a transport-level artifact (a
# method refusal, a dead gateway) and says nothing about what is actually on
# the host - it must never win a selection meant to represent real evidence.
_UNUSABLE_STATUSES = frozenset((405, 501, 502, 503, 504))


def _capture_rank(capture):
    """usable status, then GET, then root path - highest-priority first.

    `method` reads `probe_mode` as a fallback: this stage's own
    02_captures.jsonl carries `method` (POST/GET/MODERN), but
    analysis.pipeline_reader renames that key to `probe_mode` before a
    reader outside this stage ever sees it (R02 - the field was judged to
    read as an HTTP verb otherwise), so the identical value arrives under
    either name depending on which reader touched the capture first."""
    method = capture.get("method", capture.get("probe_mode"))
    return (
        capture.get("http_status") not in _UNUSABLE_STATUSES,
        method == "GET",
        capture.get("path") == "/",
    )


def select_capture(captures):
    """The capture a reviewer should look at first, out of every capture
    already filtered to ONE host - ranked (usable, GET, root path), ties
    broken by file order (Python's sort is stable). Returns
    (selected, rank, runner_up): runner_up is the next-best distinct
    capture by this ranking, or None when there is at most one capture.
    (None, None, None) when `captures` is empty."""
    if not captures:
        return None, None, None
    ranked = sorted(captures, key=lambda c: tuple(-int(v) for v in _capture_rank(c)))
    selected = ranked[0]
    runner_up = ranked[1] if len(ranked) > 1 else None
    return selected, _capture_rank(selected), runner_up


def mcp_seen(captures):
    """Whether ANY capture already filtered to ONE host ever showed MCP
    evidence: MCP-Scanner's own high tier, or a raw '"jsonrpc"' key in the
    body - the tier alone misses a JSON-RPC envelope that best_tier, for
    whatever reason, never graded high."""
    return any(
        c.get("tier") == "high" or '"jsonrpc"' in (c.get("body_snippet") or "")
        for c in captures
    )


async def _judge(host, dns_result, dark_reason, client, contact, bucket,
                 rdap_bootstrap, resolver, throttle, cache, rdap_detail,
                 captured=None):
    """Takeover verdict for ONE name, judged on its own DNS evidence — never on
    a sibling host or a target-level status.

    `dark_reason` None means the name RESOLVES: it is here for the platform lane
    (the classic subdomain takeover), not the buy-the-domain lane.

    `rdap_detail` is filled in with the parsed RDAP domain object when there was
    one; the wrapper below turns it into the verdict's lifecycle keys.
    """
    cname_chain = dns_result.get("cname_chain") or []
    final_target = cname_chain[-1] if cname_chain else host
    cname_platform = match_cname(final_target) if final_target else None

    def mech(name):
        # Per-NAME, not per-platform. A mechanism is normally a property of the
        # platform, but Heroku's is false everywhere EXCEPT predictable-URL
        # Review Apps - see platforms.mechanism_value.
        return mechanism_value(cname_platform, name, host)


    # WHICH of platforms.json's two mechanisms a resolving name is exposed to is
    # decided by HOW it reached the platform, not by the platform alone:
    #   reached by CNAME     -> the attacker has to make the platform serve
    #                           somebody else's name off their own resource
    #                           (mechanism A, claim_custom_domain)
    #   the name IS the slot -> the attacker re-registers the slot itself
    #                           (mechanism B, claim_tenant_slot; only reachable
    #                           at all when DEGATE_DIRECT_TENANTS is on)
    mechanism = "claim_custom_domain" if cname_chain else "claim_tenant_slot"

    # A name sitting UNDER a provider-owned suffix is a tenant slot: the
    # deployer never registered a domain, they registered a name inside somebody
    # else's. That single fact decides both branches below - RDAP is the wrong
    # question for it, and it must never fall through to "nothing here".
    slot_suffix = provider_owned_suffix(host)

    if dark_reason is None:
        # RDAP is informative ONLY for a name that does not resolve. Nothing
        # resolves under an unregistered apex, so asking here would spend a
        # third-party request to be told REGISTERED every time. (Not strictly
        # true - stale caches, NXDOMAIN-hijacking resolvers and TLD wildcards
        # are all exceptions - but reaching this branch needs a CNAME served by
        # the apex's own nameservers, which narrows it to near zero. See the
        # resolver pinning and the NXDOMAIN floor check for the other half.)
        rdap_status = rdap.NOT_APPLICABLE
    else:
        domain = _registrable_domain(host)
        if slot_suffix:
            # Asking a registry whether a provider's suffix is registered is a
            # meaningless question with a dangerous failure direction: one
            # UNREGISTERED and we would report an entire platform as buyable.
            # The tenant slot is the real question and the platform lane asks it.
            rdap_status = rdap.NOT_APPLICABLE
        else:
            # max_age_days=0: a dark name is the actionable population and must
            # never be answered from a PREVIOUS RUN's cache. Within one run the
            # cache still dedupes - see RdapCache.fresh.
            rdap_status = await rdap.lookup(
                domain, client, contact, bootstrap=rdap_bootstrap,
                bucket=bucket, resolver=resolver, throttle=throttle, cache=cache,
                max_age_days=0, details=rdap_detail)

    # `claimable` is settled HERE, where every input to it is in hand:
    # rdap_status was just computed, and cname_platform/mech/final_target have
    # been since the top. It needs no body - "could somebody else take it" is a
    # question about the platform's rules, not about what is currently served -
    # so it does not wait for the fetch below, and no branch has to re-derive it
    # from the `reason` label it eventually gets.
    claimable = _claimable(rdap_status, cname_chain, cname_platform, mech,
                           final_target)
    # A dark name is settled by DNS alone; the resolving lane overwrites this
    # once the body (captured or fetched) is in hand.
    served = SERVED_NOTHING if dark_reason is not None else SERVED_UNKNOWN

    def _verdict(method, platform, confidence, reason):
        """The one shape every return site below emits.

        `takeoverable` and `review` are DERIVED here and nowhere else: nine
        return sites each assigning their own boolean is how "the slot is empty"
        and "somebody could claim it" became one word in the first place.
        """
        return {
            "method": method,
            "platform": platform,
            "confidence": confidence,
            "served": served,
            "claimable": claimable,
            "review": _needs_review(served, claimable),
            "reason": reason,
        }

    if rdap_status == rdap.UNREGISTERED:
        return _verdict(
            "RDAP_UNREGISTERED",
            cname_platform["platform"] if cname_platform else None,
            "high", "rdap_unregistered_domain"), rdap_status

    # Only a platform that answers `true` for the mechanism under test is worth
    # a request: on `false` there is nothing to find, and on `null` a body would
    # tell us whether the slot is occupied without telling us whether it could
    # be claimed - so it buys an unknown a request and leaves it unknown.
    # The dark lane's gate is `confirmation == "body"` alone, which is what the
    # retired `vulnerable and confirmation == "body"` already evaluated to.
    confirmable = cname_platform is not None and bool(cname_platform.get("body_fingerprint"))
    if dark_reason is None:
        # Probe if EITHER mechanism could be live, not just the one the arrival
        # shape names. A name reached by CNAME is definitely exposed to A, and
        # MAY also be exposed to B when its target is a tenant slot the victim
        # can free - and both mechanisms produce the identical observable, the
        # platform serving its not-found page for this name. Asking only A here
        # dropped Azure App Service's 11 names (A false, B true, and a freed
        # Azure slot still answers "404 Web Site not found") to a clean negative
        # with no request. The probe is the same single GET whichever mechanism
        # applies, so buying back the coverage costs nothing.
        mech_live = confirmable and _possible(mech, cname_chain, cname_platform)
        # That gate exists to avoid SPENDING a request on a platform whose
        # mechanism nobody has established. A body stage 2 already captured for
        # this exact name costs nothing, so the reasoning does not reach it -
        # and withholding it left 229 Vercel and 238 Railway tenant slots in
        # review as undifferentiated unknowns when the answer for most of them,
        # "the slot is occupied", was already sitting on disk.
        confirmable = mech_live or (confirmable and captured is not None)

    # Captures only ever describe `host`, so the dark lane - whose probe target
    # is the CNAME target - cannot use them.
    body, http_status, occupied_elsewhere = (
        captured if (captured and dark_reason is None) else (None, None, False))
    if body is None:
        if dark_reason is not None:
            probe_host = final_target if confirmable else None
        elif (cname_platform is not None and config.DEGATE_LIVE_HOST_GET
              and not occupied_elsewhere
              and not _settled_negative(cname_chain, cname_platform, mech)):
            # Deliberately NOT gated on `confirmable`: occupancy needs no
            # fingerprint, so a name with nothing on disk is worth one GET
            # whatever its platform's confirmation mode. 62 rows in the 08-22
            # arms had no evidence of any kind and no way to be answered.
            #
            # T36: and gated on it being UNANSWERED. A host already known
            # occupied by some other capture cannot be moved by this GET -
            # occupied_elsewhere short-circuits ahead of both_match below - so
            # the request is the same pure footprint this branch already
            # refuses to spend on a settled negative. 72 hosts in the 08-24
            # arms.
            #
            # Gated on the question still being OPEN, though. Where every
            # applicable mechanism is documented false the verdict is already a
            # clean negative without asking anyone, so a request there is pure
            # footprint carrying no information - which is what the older "a
            # platform with no body fingerprint is never fetched" rule was
            # protecting, and it still holds for exactly those names.
            probe_host = host
        else:
            probe_host = None
        if probe_host is not None:
            body, http_status = await _confirm_body(
                client, probe_host, contact, bucket, throttle)

    # Asked of THIS platform directly - never "which platform is this?", whose
    # answer depends on where the entry sits in platforms.json.
    both_match = (cname_platform is not None and body is not None
                  and body_matches(body, cname_platform))
    # Lifted out of the branches for the same reason `claimable` was: this is
    # the point where the evidence is in hand. Every return site below reads the
    # answer; none of them recompute it, and none of them read it back off the
    # `reason` string.
    served = _served(dark_reason, occupied_elsewhere, body, http_status, both_match)

    if cname_platform:
        if dark_reason is None:
            # Settle OCCUPANCY first, because it needs no platform data: if
            # something coherent answered for this name, an app is on the slot
            # and no mechanism can claim it. This is the only branch that speaks
            # for the 15 vendored platforms with no body fingerprint, where the
            # comparison below has nothing to compare against.
            #
            # `occupied_elsewhere` wins over the fingerprint outright, which is
            # why it is checked before both_match rather than beside it: if ANY
            # capture for this host completed an MCP handshake or answered
            # coherently, an app is deployed, and a not-found page on some other
            # path cannot unsay that. Without this a handshake at /mcp plus the
            # platform's 404 at / would report a live MCP server as a vacant slot
            # - stage 3 calling it MCP_OPEN while stage 4 called it claimable. No
            # name did both in the 08-22 arms, and nothing prevented it either.
            if occupied_elsewhere or (_is_occupied(body, http_status) and not both_match):
                return _verdict("PROVIDER_FINGERPRINT",
                                cname_platform["platform"], "high",
                                "resolving_name_occupied"), rdap_status
            # A resolving name is takeoverable only if the platform, asked about
            # THIS name, says it has no deployment for it. Nothing else in the
            # DNS distinguishes a claimed slot from an abandoned one.
            #
            # This branch once returned `both_match` computed from a fetch of the
            # CNAME target, which for the 155 Vercel names was the single shared
            # host cname.vercel-dns.com - the same URL, the same "deployment
            # could not be found", for every one of them. 128 live claimed sites,
            # Notion's and X's developer docs among them, were published as
            # takeoverable at HIGH confidence.
            if (mech(mechanism) == "NO"
                    and not _possible(mech, cname_chain, cname_platform)):
                # Every mechanism that could apply here is documented as
                # prevented (see claim_evidence). That is a clean negative, not
                # a question. Deliberately NOT symmetric with the probe gate
                # above: `null` on the other mechanism leaves this a clean
                # negative rather than review, because treating every unknown as
                # a question would move 681 Railway names into review and drown
                # the 27 that are genuinely open.
                return _verdict("PROVIDER_FINGERPRINT",
                                cname_platform["platform"], "low",
                                "resolving_mechanism_documented_false"), rdap_status
            if body is not None and cname_platform.get("body_fingerprint"):
                # The platform answered about this exact name, so the OBSERVATION
                # is high confidence either way. What it licenses is not.
                # Gated on the platform HAVING a fingerprint: without one, a
                # non-match means only that we had nothing to match with, and
                # reading that as "somebody's app" is a confident negative built
                # on an absence. With one, it is real evidence - a vacant slot
                # would have served the fingerprint instead.
                if not both_match:
                    # It served something real: the slot is somebody's. That is a
                    # clean negative under every mechanism at once - an occupied
                    # slot cannot be claimed whether or not anyone has documented
                    # how this platform's freed ones behave.
                    return _verdict("PROVIDER_FINGERPRINT",
                                    cname_platform["platform"], "high",
                                    "resolving_fingerprint_mismatch"), rdap_status
                # The `body_confirms_tenant_slot is False` branch that used to
                # sit here is DELETED, not disabled. It guarded the case where a
                # fingerprint proves the RESOURCE is absent without proving the
                # SLOT is free - GitHub Pages serves the same page for a user
                # who exists with no Pages site as for a username nobody holds.
                # That protection did not go away, it moved: the entry now
                # states the weaker grade outright (Pages is LOW, Vercel and
                # Railway MEDIUM) instead of carrying a modifier for stage 4 to
                # apply. Left in place it would have read as live protection
                # while `test_no_entry_carries_the_deleted_fields` guaranteed
                # the key absent and the `.get` default made it unreachable.
                if _possible(mech, cname_chain, cname_platform):
                    return _verdict("PROVIDER_FINGERPRINT",
                                    cname_platform["platform"], "high",
                                    "resolving_mechanism_confirmed"), rdap_status
                # The platform says it has no deployment for this name, but
                # nobody has established whether its freed slots return to the
                # pool. High-confidence observation, unknown consequence: that is
                # the definition of review, and platforms.json's null contract
                # says an unknown never becomes takeoverable on its own.
                return _verdict("PROVIDER_FINGERPRINT",
                                cname_platform["platform"], "high",
                                "resolving_reclaim_undocumented"), rdap_status
            # Everything left is an open question, and all of it goes to review:
            #  - the mechanism is `null`, i.e. nobody has established whether
            #    this platform can be claimed this way at all. An unknown is not
            #    a clean negative; answering it with silence is what made 1,316
            #    direct-tenant names invisible.
            #  - or it is `true` but unconfirmable from here: no body
            #    fingerprint, the live GET is off, or the GET never landed.
            #    Falling through to `takeoverable: False` would turn every
            #    timeout into a claimed slot.
            return _verdict("PROVIDER_FINGERPRINT",
                            cname_platform["platform"], "low",
                            "resolving_mechanism_unconfirmed"), rdap_status
        nxdomain_confirmed = (
            cname_platform.get("target_nxdomain")
            and dark_reason == "DANGLING_CNAME"
        )
        # The `confirmation == "not_claimable"` arm that used to sit here is
        # gone with the field. It forced low confidence on 14 entries by
        # asserting they were unclaimable - a claim that is now the graded
        # claim_* fields' to make, and which those fields sometimes disagreed
        # with. Confidence follows the evidence we actually hold.
        if both_match or nxdomain_confirmed:
            confidence = "high"
        else:
            confidence = "medium"
        # The dark lane's own `takeoverable`/`review` booleans are gone: both are
        # now derived in `_verdict` from the same two fields every other row
        # uses. What they used to say, and where it went:
        #
        #   `auto_confirmable(...) and any(mech(m) is True ...)` -> the second
        #     half IS the claimable grade (mechanism true, no generated-slot
        #     shape, no account scope, body able to see the slot -> HIGH). The
        #     first half is dropped on purpose: `confirmation` answers "can we
        #     recognise this without a human", which is orthogonal to "could
        #     somebody else claim it" - platforms.py says so in as many words -
        #     and folding it into a claimability grade is exactly the kind of
        #     conflation this split exists to end. It changes nothing on the
        #     08-25 arms (no dark row sits on a platform that is both
        #     non-auto-confirmable and documented true), so the effect is on
        #     future data, not on this one.
        #   `unresolved and not takeoverable and confirmation != not_claimable`
        #     -> a null mechanism is now GRADED (claimable UNKNOWN), which is
        #     what platforms.json's "never to silence" contract actually asked
        #     for. It is no longer parked in the review queue, where it was
        #     mixed in with rows whose OBSERVATION is missing.
        return _verdict("PROVIDER_FINGERPRINT", cname_platform["platform"],
                        confidence, "dark_name_platform_match"), rdap_status

    if slot_suffix:
        # Under a provider-owned suffix but no platforms.json row matched, so
        # nobody has asked whether this provider's slots are claimable. Absence
        # from that file means "not researched", never "not takeoverable" -
        # reading it the other way is what left 23 dark .ts.net names scored
        # NONE while Tailscale Funnel was simply missing from the database.
        #
        # That open question is now carried by `claimable` (no route scores at
        # all, so the grade is UNKNOWN) instead of by `review`. It is still
        # never silence, and it is no longer mixed in with the rows where an
        # OBSERVATION is missing, which is all a human can supply.
        return _verdict("PROVIDER_TENANT_SLOT", None, "low",
                        "provider_tenant_slot_unresearched"), rdap_status

    return _verdict("NONE", None, "low", "no_platform_match"), rdap_status


async def _build_verdict_for_host(host, dns_result, dark_reason, client, contact,
                                  bucket, rdap_bootstrap, resolver=None,
                                  throttle=None, cache=None, captured=None):
    """_judge, plus the RDAP lifecycle keys the registry's 200 carried.

    They are attached HERE, once, rather than repeated across _judge's six
    return sites — and inside the VERDICT dict rather than beside it, because
    the verdict is the only thing both callers (this stage's run() and watch.py,
    which calls this function verbatim) pass through untouched. Anything added
    to the row instead would have needed watch.py to special-case it.

    `rdap_lifecycle` is None when no domain object was parsed: RDAP was
    NOT_APPLICABLE, the answer was 404/inconclusive, or a previous run's cached
    status answered it. That is distinct from a lifecycle whose arrays are
    empty, which means the registry answered and publishes no status/events.

    Deliberately NOT folded into `takeoverable`: that field means "someone could
    take this over now", and a domain in redemption is the opposite - it is
    registered now, and nobody, including us, can have it for another 5-35 days.
    Merging the two would put names into the takeoverable count that no notified
    party can act on and no attacker can register today. `pending_release` is a
    separate, later, and less certain claim, so it gets a separate field.
    """
    rdap_detail = {}
    verdict, rdap_status = await _judge(
        host, dns_result, dark_reason, client, contact, bucket, rdap_bootstrap,
        resolver, throttle, cache, rdap_detail, captured)
    verdict["rdap_lifecycle"] = rdap.lifecycle(rdap_detail)
    return verdict, rdap_status


def _stub_verdict(rdap_status, confidence, reason):
    """The DEAD_A_RECORD stub row, in the same two-field shape as every other
    verdict - so `review` comes from `_needs_review` here too, and there is
    still exactly one place it is decided.

    served: DEAD_A_RECORD is one of the three dark statuses, and dark means
    nothing is deployed on the name. Nothing was fetched and nothing needs to
    be: stage 3 already established that every connection to this target was
    refused.

    claimable: the registry route is the only one that can apply - there is no
    host to match against a platform, which is why this row exists at all - and
    it reads the answer the lookup above already produced, EXCEPT for
    UNREGISTERED. A name that resolves to an A record while its registrable
    domain reads unregistered is self-contradictory (a stale resolver, an
    NXDOMAIN-hijacking resolver, a TLD wildcard), so the registry's answer is
    not usable as one: that is UNKNOWN, not HIGH, and the `contradiction` key
    the caller adds records why. Grading it HIGH would publish the very row the
    contradiction check exists to withhold.
    """
    # `unknown_because` is deliberately NOT called `reason`: this function
    # already has a `reason` parameter carrying the BRANCH name, and shadowing
    # it silently replaced every stub row's branch label with a grade
    # explanation. Two different fields, one obvious name.
    grade, unknown_because = _rdap_route(rdap_status)
    if rdap_status == rdap.UNREGISTERED:
        # The contradiction case: RDAP says nobody holds the domain, yet a live
        # A record answered. Grading that HIGH would publish the row the guard
        # exists to withhold, so the disagreement itself is the open question.
        grade, unknown_because = "UNKNOWN", UNKNOWN_REGISTRY_INCONCLUSIVE
    claimable = ({"grade": grade, "via": "rdap", "reason": unknown_because}
                 if grade else dict(_NO_ROUTE))
    served = SERVED_NOTHING
    return {
        "method": "NONE",
        "platform": None,
        "confidence": confidence,
        "served": served,
        "claimable": claimable,
        "review": _needs_review(served, claimable),
        "reason": reason,
        # No name was judged, so no registry was asked - same "not None because
        # empty, None because unasked" rule as every other row.
        "rdap_lifecycle": None,
    }


async def _stub_lookup(target_id, client, contact, bucket, rdap_bootstrap,
                       resolver, throttle, cache):
    """T28: the DEAD_A_RECORD stub row has no dark host to judge, but the name
    is sitting right there in target_id, so the registration question is
    answerable without asking anyone. Returns (rdap_status, verdict).

    An IP-literal authority has no registrable domain, so NOT_ASKED (T27)
    still applies - there is nothing to ask, not just nobody asking it.
    """
    authority = target_id.rsplit(":", 1)[0]
    if is_ip_literal(authority):
        return rdap.NOT_ASKED, _stub_verdict(
            rdap.NOT_ASKED, "low", "dead_a_record_ip_literal")

    domain = _registrable_domain(authority)
    rdap_detail = {}
    # max_age_days=0: same dark-name policy _judge uses - never answer the
    # actionable population from a previous run's cache.
    rdap_status = await rdap.lookup(
        domain, client, contact, bootstrap=rdap_bootstrap, bucket=bucket,
        resolver=resolver, throttle=throttle, cache=cache, max_age_days=0,
        details=rdap_detail)

    if rdap_status == rdap.REGISTERED:
        # Somebody owns the domain; a dead A record on it is not a takeover.
        verdict = _stub_verdict(rdap_status, "high",
                                "dead_a_record_domain_registered")
        verdict["rdap_lifecycle"] = rdap.lifecycle(rdap_detail)
        return rdap_status, verdict

    verdict = _stub_verdict(rdap_status, "low", "dead_a_record_rdap_inconclusive")
    verdict["rdap_lifecycle"] = rdap.lifecycle(rdap_detail)
    if rdap_status == rdap.UNREGISTERED:
        # A name that resolves to an A record while its registrable domain is
        # unregistered is self-contradictory (stale resolver, an
        # NXDOMAIN-hijacking resolver, a TLD wildcard) - flag it with the
        # contradiction on record, never publish it as a finding. `_stub_verdict`
        # is what keeps it unpublished: it grades the contradicted registry
        # answer UNKNOWN rather than HIGH.
        verdict["reason"] = "dead_a_record_contradiction_unregistered"
        verdict["contradiction"] = "dead_a_record_but_registrable_domain_unregistered"
    return rdap_status, verdict


def _provenance(seed_path):
    """host -> how we came to know the name. A takeoverable=true count is not a
    count of anything actionable without this: coppertruth.net has been
    high-confidence takeoverable since 08-10, but it entered as a Shodan PTR
    label on an IP whose real MCP service is a different name, so registering it
    would intercept no client.

    UNKNOWN is a real answer. A host-arm name that is neither a PTR label nor
    obviously published is not distinguishable from the seed, and guessing would
    put a confident label on the thing this field exists to expose.
    """
    if not seed_path or not os.path.exists(seed_path):
        return {}
    seed = read_stage(seed_path)
    targets = seed if isinstance(seed, list) else seed.get("targets", [])
    prov = {}
    for t in targets:
        sources = {s.get("source", "") for s in (t.get("sources") or [])}
        if any(x.startswith("registry:") for x in sources):
            kind = "PUBLISHED_LISTING"
        elif "censys_web" in sources:
            kind = "CERT_OR_WEB_PROPERTY"
        elif t.get("kind") == "ip":
            kind = "SCANNER_PTR_LABEL"
        else:
            kind = "UNKNOWN"
        authority = (t.get("authority") or "").lower()
        if authority and not is_ip_literal(authority):
            prov.setdefault(authority, kind)
        # Names that only ever appear as an alias of an IP-keyed target are
        # scanner-attached labels, not anything anyone published.
        for alias in (t.get("aliases") or []):
            a = alias.lower()
            if a and not is_ip_literal(a):
                prov.setdefault(a, "SCANNER_PTR_LABEL" if t.get("kind") == "ip" else kind)
    return prov


def run(input_path=None, captures_path=None, output_path=None, contact=None,
        client=None, rdap_bootstrap=None, resolver=None, seed_path=None,
        degate=None, cache=None):
    if not contact:
        raise ValueError(
            "stage 4 makes RDAP + confirmation requests and requires --contact; none was given"
        )

    input_path = input_path or config.STAGE_FILES["03"]
    captures_path = captures_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["04"]
    seed_path = seed_path if seed_path is not None else config.STAGE_FILES.get("01")
    degate = config.DEGATE_PLATFORM_LANE if degate is None else degate

    prov = _provenance(seed_path)
    state = read_stage(input_path)
    status_by_target = {r["target_id"]: r["resolution_status"] for r in state}
    host_dns_by_target = _load_host_dns(captures_path)
    host_evidence = _load_host_evidence(captures_path)
    # Cheap guard on the thing every dark verdict rests on: that a nonexistent
    # name is reported as nonexistent. Reads the frozen captures, costs nothing.
    warn_if_no_nxdomain(d.get("status") for hosts in host_dns_by_target.values()
                        for d in hosts.values())

    bucket = TokenBucket(config.HTTP_RATE_LIMIT)
    # A global cap cannot see concentration: .com is 39.9% of registrable
    # domains and Vercel is 64% of the body lane, and each of those is ONE
    # server. Pace per endpoint on top of the global rate.
    throttle = RegistryThrottle(config.HTTP_RATE_LIMIT,
                                config.RDAP_RATE_PER_REGISTRY)
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=config.HTTP_TIMEOUT)
    # A resolver drives the NS/SOA fallback for TLDs with no RDAP service. Live
    # runs get a real one; tests inject a fake (or omit it to stay RDAP-only).
    if resolver is None and owns_client:
        resolver = make_resolver()

    async def _main():
        verdicts = []
        nonlocal rdap_bootstrap
        try:
            # Fetch the IANA RDAP bootstrap once for the whole batch (live runs pass
            # None); without this the RDAP_UNREGISTERED lane never resolves a registry.
            if rdap_bootstrap is None:
                rdap_bootstrap = await rdap.fetch_bootstrap(client, contact, bucket)
            # Judge every DARK NAME on its own, regardless of whether its IP is
            # otherwise alive — the raw per-host DNS is the authority here, not the
            # target-level status a live sibling vhost could have flipped to ALIVE.
            for target_id, host_dns in sorted(host_dns_by_target.items()):
                dark = _dark_hosts(host_dns)
                # De-gated: names that still resolve but sit on a platform
                # pattern. platforms.json carries a `confirmation: body` mode
                # (26 of 63 entries) that the dark gate can never reach - a
                # lane in the data with no way in.
                candidates = dark + (_live_platform_hosts(host_dns) if degate else [])
                for host, dns_result, reason in candidates:
                    verdict, rdap_status = await _build_verdict_for_host(
                        host, dns_result, reason, client, contact, bucket,
                        rdap_bootstrap, resolver, throttle=throttle, cache=cache,
                        captured=host_evidence.get(host))
                    verdicts.append({
                        "target_id": target_id, "host": host,
                        "resolution_status": reason or "RESOLVES",
                        "rdap_status": rdap_status,
                        "judged_host": host,
                        "provenance": prov.get(host, "UNKNOWN"),
                        # Per-record, because a snapshot date cannot answer "when
                        # was THIS name last checked" once runs are incremental.
                        "checked_at": _now(),
                        "verdict": verdict})
                # A target that resolves but refused every connection (DEAD_A_RECORD)
                # carries no dark name to buy — keep flagging it for manual review
                # rather than dropping it silently.
                if not dark and status_by_target.get(target_id) == "DEAD_A_RECORD":
                    # T28: the name is sitting in target_id, so ask the
                    # registry about it instead of flagging NOT_ASKED
                    # unconditionally (T27 covers the IP-literal case, where
                    # there is genuinely nothing to ask).
                    rdap_status, verdict = await _stub_lookup(
                        target_id, client, contact, bucket, rdap_bootstrap,
                        resolver, throttle, cache)
                    verdicts.append({
                        "target_id": target_id, "host": None,
                        "resolution_status": "DEAD_A_RECORD",
                        "rdap_status": rdap_status,
                        "judged_host": None, "provenance": None,
                        "checked_at": _now(), "verdict": verdict})
        finally:
            if owns_client:
                await client.aclose()
        return verdicts

    verdicts = asyncio.run(_main())
    write_stage(output_path, verdicts)
    return verdicts
