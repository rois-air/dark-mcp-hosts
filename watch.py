#!/usr/bin/env python3
"""Re-check every known MCP name for takeoverability - DNS + RDAP only.

    ./watch.py --contact <address>

--contact is a precondition, not a payload: config.user_agent_for validates it
and returns a fixed template, so the address is never put on the wire. Do not
write a real address into a docstring, an example, or a crontab comment.

Names come from the frozen snapshots: EVERY non-IP name any census touched, with
no predicate at all. Takeoverability is a property of the name, not of what we
found serving on it, and both previous filters here excluded names that could
still lapse. Each run writes watch/<date>.json and prints what changed since the
previous run - the diff is the product, not the census.

This never runs the MCP probe. The traffic is DNS to a resolver, RDAP to a
registry, and one GET per name whose CNAME points at a body-confirmable
platform - 243 of them, to the NAME UNDER TEST, because its CNAME target is a
shared ingress that answers the same thing for claimed and abandoned names
alike (see config.DEGATE_LIVE_HOST_GET). GET / only, no retries, judging is
sequential, so it is one request at a time under the global rate limit.

Detection only, unchanged: it reads DNS and registry records and stops.

ponytail: no scheduler, no daemon, no database. A cron line and one json file
per run; `watch/*.json` is the history. Add a store when the diff needs a
query the filenames can't answer.
"""
import argparse
import asyncio
import datetime
import glob
import json
from collections import Counter
import os
import sys

import dns.asyncresolver
import httpx

from darkhosts import config, rdap
from darkhosts.platforms import PLATFORMS
from darkhosts.rdap_cache import RdapCache
from darkhosts.stages import s4_takeover
from darkhosts.stages.s4_takeover import is_claim
from darkhosts.stages.s2_probe import resolve_host
from darkhosts.adapters import is_ephemeral_tunnel
from darkhosts.stages.s3_classify import is_ip_literal
from darkhosts.util_io import write_stage
from darkhosts.util_net import RegistryThrottle, TokenBucket, make_resolver, warn_if_no_nxdomain
from freeze import rows

# ponytail: DNS only, and to your own resolver - none of this reaches a target
# host, so PROBE_CONCURRENCY (which exists to protect third parties) does not
# apply. Lower it if your resolver starts dropping answers.
DNS_CONCURRENCY = 50


# The one state that affirmatively says "not an MCP server": an HTTP response
# came back, no MCP evidence in it, and it was not a redirect or a WAF page.
# Every other state - including UNREACHABLE and the INDETERMINATE_* trio - is
# "we could not tell", which is not the same claim.
NOT_MCP = "NOT_MCP_UNVERIFIED"


def watched_names(snapshot_root):
    """Every non-IP name that MAY be an MCP server -> the snapshots it came from.

    The only exclusion is a name whose EVERY observation, across every snapshot
    and port, was NOT_MCP_UNVERIFIED - it answered, and there was no MCP in the
    answer. That drops 7,976 of 40,085 names and zero of the 19 ever found
    takeoverable.

    Nothing else is filtered, because the two earlier predicates here were both
    wrong in the same direction:

      1. MCP-present only. An already-dark name cannot be fingerprinted for MCP,
         so its state is UNREACHABLE and this excluded every known takeoverable
         BY CONSTRUCTION - all 12 of the registry arm's, silently.
      2. MCP-present plus verdict-carrying. Better, but still 9,109 names short
         of the census: a name that was neither MCP-positive nor dark at probe
         time got no verdict row, and can still lapse next month.

    Both failed by reading "we could not tell" as "no". UNREACHABLE in
    particular is what a name looks like AFTER it goes dark, so excluding it
    excludes the finding. One MCP-suggestive observation anywhere keeps a name
    watched forever - a host that answered once is a host worth re-checking.

    Names come from the seeds (authority + aliases). Captures add only 12 names
    beyond that, 11 of which are malformed redirect artefacts, and reading 250 MB
    of jsonl per run to find them is not worth it.
    """
    names, maybe = {}, set()
    for seed_path in sorted(glob.glob(os.path.join(snapshot_root, "*", "01_seed.json"))):
        snap_dir = os.path.dirname(seed_path)
        snap = os.path.basename(snap_dir)
        state_path = os.path.join(snap_dir, "03_state.json")
        states = ({r["target_id"]: r.get("mcp_state") for r in rows(state_path)}
                  if os.path.exists(state_path) else {})
        for t in rows(seed_path, "targets"):
            # A missing state row means never classified, which is not a "no".
            could_be_mcp = states.get(t["target_id"], NOT_MCP) != NOT_MCP
            # authority + aliases: on the host arm the authority is often the IP
            # and the buyable name is only in aliases.
            for host in [t.get("authority")] + list(t.get("aliases") or []):
                if not host or is_ip_literal(host):
                    continue
                if is_ephemeral_tunnel(host):
                    continue  # a rotating lease, not a domain anyone lets lapse
                host = host.lower()
                names.setdefault(host, set()).add(snap)
                if could_be_mcp:
                    maybe.add(host)
    return {h: sorted(s) for h, s in sorted(names.items()) if h in maybe}


def all_provenance(snapshot_root):
    """host -> provenance, merged across snapshots. First non-UNKNOWN answer
    wins: a name published in a registry stays PUBLISHED_LISTING even if a
    scanner arm also stumbled onto it later.
    """
    prov = {}
    for seed_path in sorted(glob.glob(os.path.join(snapshot_root, "*", "01_seed.json"))):
        for host, kind in s4_takeover._provenance(seed_path).items():
            if prov.get(host, "UNKNOWN") == "UNKNOWN":
                prov[host] = kind
    return prov


# A name in either state is ours: PURCHASED/CLAIMED is a fresh hold this run,
# ALREADY_HELD is one from an earlier run's reconcile against the registrar/
# platform. Either way the watcher must stop treating it as up for grabs.
_HELD_DOMAIN_STATUSES = {"PURCHASED", "ALREADY_HELD"}
_HELD_PLATFORM_STATUSES = {"CLAIMED", "ALREADY_HELD"}


def _platform_suffix(platform_name):
    """The literal hostname suffix a claimed tenant slot lives under, e.g.
    "vercel" -> ".vercel.app" - the SAME cname_patterns platforms.json already
    uses to recognise a dangling name on that platform, so the two can never
    drift. None for a platform acquire.py doesn't yet know how to claim, or
    one whose pattern has no single literal suffix.
    """
    name = (platform_name or "").lower()
    for p in PLATFORMS:
        if p["platform"].lower() != name:
            continue
        for pattern in p["cname_patterns"]:
            if pattern.startswith("*.") and "*" not in pattern[2:]:
                return pattern[1:]
    return None


def held_names(acquire_dir):
    """Every name acquire.py's logs say we hold, lowercased - a bought
    domain, or a claimed tenant slot's <slot>.<platform suffix>. Read only:
    this is the one place watch.py looks at acquire.py's output, and it never
    calls into acquire.py itself.
    """
    held = set()
    if not os.path.isdir(acquire_dir):
        return held
    for path in sorted(glob.glob(os.path.join(acquire_dir, "*.json"))):
        for row in rows(path, "rows"):
            status = row.get("status")
            if "domain" in row and status in _HELD_DOMAIN_STATUSES:
                held.add(row["domain"].lower())
            elif "platform" in row and status in _HELD_PLATFORM_STATUSES:
                suffix = _platform_suffix(row["platform"])
                if suffix:
                    held.add(f"{row['slot']}{suffix}".lower())
    return held


async def _resolve_all(names, resolver, progress):
    """host -> dns evidence, for every name at once."""
    gate = asyncio.Semaphore(DNS_CONCURRENCY)
    done = [0]

    async def one(host):
        async with gate:
            try:
                dns_result = await resolve_host(host, resolver, asyncio.sleep)
            except Exception as exc:  # a resolver blowing up is not a dark name
                dns_result = {"status": "ERROR", "a": [], "aaaa": [],
                              "cname_chain": [], "error": str(exc)}
            done[0] += 1
            if progress and done[0] % 1000 == 0:
                print(f"  resolved {done[0]}/{len(names)}", file=sys.stderr)
            return host, dns_result

    return dict(await asyncio.gather(*(one(h) for h in names)))


async def _judge(dark, contact, client, resolver, progress, bootstrap=None,
                 cache=None):
    """Takeover verdict for each dark name, reusing stage 4's judge verbatim so
    the watcher can never drift from the pipeline's definition of takeoverable.
    RDAP stays sequential: a few hundred lookups is not worth hurrying, and
    registries are third parties too.
    """
    bucket = TokenBucket(config.HTTP_RATE_LIMIT)
    # Same per-endpoint pacing as stage 4: .com is ~40% of registrable domains
    # and lands on one Verisign endpoint, so a global cap alone is not safe.
    throttle = RegistryThrottle(config.HTTP_RATE_LIMIT, config.RDAP_RATE_PER_REGISTRY)
    if bootstrap is None:
        bootstrap = await rdap.fetch_bootstrap(client, contact, bucket)
    out = []
    for i, (host, dns_result, reason) in enumerate(dark, 1):
        verdict, rdap_status = await s4_takeover._build_verdict_for_host(
            host, dns_result, reason, client, contact, bucket, bootstrap, resolver,
            throttle=throttle, cache=cache)
        # `reason` is stage 4's DARK reason, where None means "not dark, take
        # the resolving lane" - a signal stage 4 consumes and never persists.
        # Written out raw it made 3,508 of 4,426 rows say `null`, and made the
        # per-row property documented below ("resolution_status == 'RESOLVES'")
        # unusable, because no row ever carried that value.
        out.append({"host": host, "resolution_status": reason or "RESOLVES",
                    "rdap_status": rdap_status, "verdict": verdict,
                    "checked_at": s4_takeover._now()})
        if progress and i % 25 == 0:
            print(f"  judged {i}/{len(dark)}", file=sys.stderr)
    return out


def _previous(watch_dir, today_path):
    """The most recent earlier run, or None on the first ever pass."""
    earlier = sorted(p for p in glob.glob(os.path.join(watch_dir, "*.json"))
                     if p != today_path)
    return json.load(open(earlier[-1])) if earlier else None


def _report(current, previous):
    now = {r["host"] for r in current["takeoverable"]}
    held = sorted(r["host"] for r in current.get("held", []))
    if previous is None:
        print(f"first run - {len(now)} takeoverable of {current['names_watched']} watched")
        for r in current["takeoverable"]:
            print(f"  {r['verdict']['confidence']:6} {r['verdict']['method']:20} {r['host']}")
        for host in held:
            print(f"  HELD     {'':6} {'':20} {host}")
        return
    was = {r["host"] for r in previous["takeoverable"]}
    # A held name dropping out of `takeoverable` is not the real owner fixing
    # it - we neutralised it ourselves, and it gets its own HELD line instead.
    resolved = (was - now) - set(held)
    print(f"since {previous['date']}: {len(now)} takeoverable "
          f"({len(now - was)} new, {len(resolved)} resolved) "
          f"of {current['names_watched']} watched")
    by_host = {r["host"]: r for r in current["takeoverable"]}
    for host in sorted(now - was):
        v = by_host[host]["verdict"]
        print(f"  NEW      {v['confidence']:6} {v['method']:20} {host}")
    for host in sorted(resolved):
        print(f"  RESOLVED {'':6} {'':20} {host}")
    for host in held:
        print(f"  HELD     {'':6} {'':20} {host}")


async def main(contact, progress, resolver=None, client=None, rdap_bootstrap=None,
               cache=None):
    repo = os.path.dirname(os.path.abspath(__file__))
    # Overridable so the test can run against a fixture census in a tmpdir.
    # DARKHOSTS_SNAPSHOT_DIR is the same knob freeze.py uses.
    snapshot_root = os.environ.get("DARKHOSTS_SNAPSHOT_DIR") or os.path.join(repo, "snapshots")
    watch_dir = os.environ.get("DARKHOSTS_WATCH_DIR") or os.path.join(repo, "watch")
    acquire_dir = os.environ.get("DARKHOSTS_ACQUIRE_DIR") or os.path.join(repo, "acquire")
    names = watched_names(snapshot_root)
    if not names:
        sys.exit("no MCP names found in snapshots/ - nothing to watch")
    if progress:
        print(f"watching {len(names)} names", file=sys.stderr)

    # A held name is ours, not up for grabs - it never enters DNS resolution,
    # dark-candidate selection, or judging, and gets its own bucket below.
    held = held_names(acquire_dir)
    active = {h: s for h, s in names.items() if h not in held}

    if resolver is None:
        resolver = make_resolver()
    dns_by_host = await _resolve_all(list(active), resolver, progress)
    warn_if_no_nxdomain(d.get("status") for d in dns_by_host.values())

    # Reuse stage 4's own filters rather than restating them - one name at a
    # time, because each is judged independently and that is the property we
    # want here too. The de-gated lane (names that RESOLVE but sit on a platform
    # pattern) comes along for the same reason: if stage 4 judges it, so must the
    # watcher, or the two disagree about what a takeover is.
    candidates = []
    for host, dns_result in sorted(dns_by_host.items()):
        one = {host: dns_result}
        candidates += s4_takeover._dark_hosts(one)
        if config.DEGATE_PLATFORM_LANE:
            candidates += s4_takeover._live_platform_hosts(one)
    dark = candidates
    n_dark = sum(1 for c in dark if c[2])
    if progress:
        print(f"{len(dark)} to judge ({n_dark} dark, {len(dark) - n_dark} "
              f"resolving-on-a-platform), judging", file=sys.stderr)

    # A persistent cache across daily runs; dark names still bypass it via
    # max_age_days=0 inside _build_verdict_for_host, so freshness where it
    # matters is unaffected.
    cache = cache if cache is not None else RdapCache()
    if client is None:
        async with httpx.AsyncClient(timeout=config.HTTP_TIMEOUT) as owned:
            judged = await _judge(dark, contact, owned, resolver, progress,
                                  rdap_bootstrap, cache)
    else:
        judged = await _judge(dark, contact, client, resolver, progress,
                              rdap_bootstrap, cache)
    cache.save()

    prov = all_provenance(snapshot_root)
    for r in judged:
        r["provenance"] = prov.get(r["host"], "UNKNOWN")
    took = [r for r in judged if is_claim(r["verdict"])]
    current = {
        "date": datetime.date.today().isoformat(),
        "names_watched": len(names),
        # `names_judged` replaces the old `dark` int, which was BOTH redundant
        # (it equalled the two list lengths summed) and, once the platform lane
        # landed, wrong - not everything judged is dark any more. Dark is now a
        # per-row property: resolution_status == "RESOLVES" means it is not.
        "names_judged": len(judged),
        "sources": {h: names[h] for h in sorted({r["host"] for r in judged})},
        "takeoverable": took,
        # Renamed from dark_not_takeoverable for the same reason. Still retained
        # in full, so a later run can see one flip.
        "not_takeoverable": [r for r in judged if not is_claim(r["verdict"])],
        # A held name never reaches `dark`/judging above, so it needs its own
        # bucket rather than silently vanishing from both takeoverable buckets.
        "held": [{"host": h, "sources": names[h], "provenance": prov.get(h, "UNKNOWN")}
                 for h in sorted(names) if h in held],
        # A takeoverable count is not a count of anything actionable: a
        # SCANNER_PTR_LABEL row is a name a scanner found attached to an IP, and
        # registering it intercepts no client. Published here so a caveat can
        # cite a live denominator instead of one worked example.
        "takeoverable_by_provenance": dict(
            Counter(r["provenance"] for r in took).most_common()),
    }
    # A second run on the same day must not overwrite the first: that is the
    # baseline the diff is computed against, and today's run silently ate it
    # once already. `T<time>` sorts after the bare date, so _previous still
    # picks the genuinely most recent run.
    out_path = os.path.join(watch_dir, f"{current['date']}.json")
    if os.path.exists(out_path):
        stamp = datetime.datetime.now().strftime("T%H%M%S")
        out_path = os.path.join(watch_dir, f"{current['date']}{stamp}.json")
    previous = _previous(watch_dir, out_path)
    write_stage(out_path, current)
    _report(current, previous)
    print(f"wrote {out_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--contact", default=os.environ.get("DARKHOSTS_CONTACT"),
                    required=not os.environ.get("DARKHOSTS_CONTACT"),
                    help="research contact address. Validated as a precondition "
                         "only - it is NOT interpolated into the User-Agent and "
                         "is never transmitted (see config.user_agent_for)")
    ap.add_argument("--quiet", action="store_true", help="no progress on stderr")
    a = ap.parse_args()
    asyncio.run(main(a.contact, progress=not a.quiet))
