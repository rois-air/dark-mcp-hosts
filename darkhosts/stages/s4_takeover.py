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
      known host, claimable or not; not_claimable/manual platforms never
      come out takeoverable (enforced already in platforms.json).

DEAD_A_RECORD with neither lane confirming anything is a live IP that
merely refused every connection - takeoverable=false, confidence=low,
flagged for manual review rather than silently dropped.
"""
import asyncio
import datetime
import os

import dns.asyncresolver
import httpx

from .. import config, rdap
from ..adapters import is_ephemeral_tunnel
from ..platforms import match_body, match_cname
from ..util_io import read_jsonl, read_stage, write_stage
from ..util_net import RegistryThrottle, TokenBucket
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
_PROVIDER_GENERIC_SUFFIXES = (
    ".compute.amazonaws.com",
    ".compute-1.amazonaws.com",
    ".compute.amazonaws.com.cn",
    ".elb.amazonaws.com",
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
    population and are deliberately not here: checking one means a GET to a
    live host, which widens the footprint beyond "one GET per dark candidate".
    See DEGATE_DIRECT_TENANTS.
    """
    out = []
    for host, dns in sorted(host_dns.items()):
        if is_ip_literal(host) or is_ephemeral_tunnel(host):
            continue
        if host_dark_reason(dns):
            continue  # the dark lane already owns it
        chain = dns.get("cname_chain") or []
        if chain and match_cname(chain[-1]):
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
        return None
    body = bytes(resp.content or b"")[:2048]
    return body.decode("utf-8", errors="ignore")


async def _build_verdict_for_host(host, dns_result, dark_reason, client, contact,
                                  bucket, rdap_bootstrap, resolver=None,
                                  throttle=None, cache=None):
    """Takeover verdict for ONE name, judged on its own DNS evidence — never on
    a sibling host or a target-level status.

    `dark_reason` None means the name RESOLVES: it is here for the platform lane
    (the classic subdomain takeover), not the buy-the-domain lane.
    """
    cname_chain = dns_result.get("cname_chain") or []
    final_target = cname_chain[-1] if cname_chain else host
    cname_platform = match_cname(final_target) if final_target else None

    if dark_reason is None:
        # RDAP is informative ONLY for a name that does not resolve. Nothing
        # resolves under an unregistered apex, so asking here would spend a
        # third-party request to be told REGISTERED every time.
        rdap_status = rdap.NOT_APPLICABLE
    else:
        # max_age_days=0: a dark name is the actionable population and must
        # never be answered from cache. Staleness costs more than the request.
        rdap_status = await rdap.lookup(
            _registrable_domain(host), client, contact, bootstrap=rdap_bootstrap,
            bucket=bucket, resolver=resolver, throttle=throttle, cache=cache,
            max_age_days=0)

    if rdap_status == rdap.UNREGISTERED:
        return {
            "takeoverable": True,
            "method": "RDAP_UNREGISTERED",
            "platform": cname_platform["platform"] if cname_platform else None,
            "confidence": "high",
            "review": False,
        }, rdap_status

    body_platform, body = None, None
    if cname_platform and cname_platform["vulnerable"] and cname_platform["confirmation"] == "body":
        if dark_reason is not None:
            probe_host = final_target       # nothing answers at `host`
        elif config.DEGATE_LIVE_HOST_GET:
            probe_host = host               # the only request that distinguishes
        else:
            probe_host = None
        if probe_host is not None:
            body = await _confirm_body(client, probe_host, contact, bucket, throttle)
            if body:
                body_platform, _snippet = match_body(body)

    if cname_platform:
        both_match = body_platform is not None and body_platform["platform"] == cname_platform["platform"]
        if dark_reason is None:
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
            confirmable = (cname_platform["vulnerable"]
                           and cname_platform["confirmation"] == "body")
            if confirmable and config.DEGATE_LIVE_HOST_GET and body is not None:
                # Both directions are high confidence: the platform answered
                # about this exact name. `not both_match` means it served
                # something real, i.e. the slot is somebody's.
                return {
                    "takeoverable": both_match,
                    "method": "PROVIDER_FINGERPRINT",
                    "platform": cname_platform["platform"],
                    "confidence": "high",
                    "review": False,
                }, rdap_status
            # A GET that never landed is an unanswered question, not a clean
            # negative - falling through to `takeoverable: False` at HIGH
            # confidence would turn every timeout into a claimed slot.
            # Vulnerable but unconfirmable from here - either the platform has no
            # body fingerprint (`confirmation: manual`) or the live GET is off.
            # Say so rather than implying a clean negative.
            return {
                "takeoverable": False,
                "method": "PROVIDER_FINGERPRINT",
                "platform": cname_platform["platform"],
                "confidence": "low",
                "review": bool(cname_platform["vulnerable"]),
            }, rdap_status
        nxdomain_confirmed = (
            cname_platform["confirmation"] == "target_nxdomain"
            and dark_reason == "DANGLING_CNAME"
        )
        if cname_platform["confirmation"] == "not_claimable":
            confidence = "low"
        elif both_match or nxdomain_confirmed:
            confidence = "high"
        else:
            confidence = "medium"
        return {
            "takeoverable": cname_platform["vulnerable"],
            "method": "PROVIDER_FINGERPRINT",
            "platform": cname_platform["platform"],
            "confidence": confidence,
            "review": False,
        }, rdap_status

    return {
        "takeoverable": False,
        "method": "NONE",
        "platform": None,
        "confidence": "low",
        "review": False,
    }, rdap_status


_REVIEW_VERDICT = {
    "takeoverable": False, "method": "NONE", "platform": None,
    "confidence": "low", "review": True,
}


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
        resolver = dns.asyncresolver.Resolver()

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
                        rdap_bootstrap, resolver, throttle=throttle, cache=cache)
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
                    verdicts.append({
                        "target_id": target_id, "host": None,
                        "resolution_status": "DEAD_A_RECORD",
                        "rdap_status": rdap.INCONCLUSIVE,
                        "judged_host": None, "provenance": None,
                        "checked_at": _now(), "verdict": dict(_REVIEW_VERDICT)})
        finally:
            if owns_client:
                await client.aclose()
        return verdicts

    verdicts = asyncio.run(_main())
    write_stage(output_path, verdicts)
    return verdicts
