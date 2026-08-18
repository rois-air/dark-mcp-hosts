#!/usr/bin/env python3
"""Re-check every known MCP name for takeoverability - DNS + RDAP only.

    ./watch.py --contact <address>

--contact is a precondition, not a payload: config.user_agent_for validates it
and returns a fixed template, so the address is never put on the wire. Do not
write a real address into a docstring, an example, or a crontab comment.

Names come from the frozen snapshots: every host a census saw MCP on, PLUS
every host that already carries a stage-4 verdict. The second half is not
optional - an already-dark name has no MCP state to be present in, so watching
MCP-present alone drops every known takeoverable. Each run writes
watch/<date>.json and prints what changed since the previous run - the diff is
the product, not the census.

This never contacts an MCP server. The only traffic is DNS to a resolver and
RDAP to a registry, plus (for a CNAME already pointed at a body-confirmation
platform) one GET to THAT PLATFORM - never to the name under test. That is why
it is safe to run on a schedule when the full pipeline is not: no probe, no
per-host lane, nothing for the one-request-per-host rule to govern.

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
import os
import sys

import dns.asyncresolver
import httpx

from darkhosts import config, rdap
from darkhosts.rdap_cache import RdapCache
from darkhosts.stages import s4_takeover
from darkhosts.stages.s2_probe import resolve_host
from darkhosts.stages.s3_classify import is_ip_literal
from darkhosts.util_io import write_stage
from darkhosts.util_net import RegistryThrottle, TokenBucket
from freeze import rows

# The states that mean "we saw MCP here". Kept in sync with analysis/hosting.py
# MCP_STATES by hand; if a third copy shows up, move it into config.
MCP_PRESENT = frozenset({
    "MCP_OPEN", "MCP_AUTH_PROTECTED", "MCP_PRESENT_UNREACHED",
    "MCP_ENDPOINT_PROBE_FAILED", "MCP_OPEN_UNCONFIRMED", "MCP_PRESENT_DISABLED",
})

# ponytail: DNS only, and to your own resolver - none of this reaches a target
# host, so PROBE_CONCURRENCY (which exists to protect third parties) does not
# apply. Lower it if your resolver starts dropping answers.
DNS_CONCURRENCY = 50


def watched_names(snapshot_root):
    """Every non-IP name worth re-checking -> the snapshots it came from.

    TWO populations, because either alone is wrong:

      1. Names a census saw MCP on. These were healthy then and may lapse
         later - the "went dark since" case.
      2. Names that already have a stage-4 verdict. These were ALREADY dark
         when the census ran, which is why they carry a verdict at all.

    Population 2 is not an extra: it is mandatory. A name that does not resolve
    cannot be fingerprinted, so its mcp_state is UNREACHABLE and population 1
    excludes it BY CONSTRUCTION - which silently dropped all 12 of the registry
    arm's takeoverable names, the exact set most worth watching. Selecting on
    MCP-present alone looks right and can never surface its own blind spot.
    """
    names = {}

    def add(host, snap):
        if host and not is_ip_literal(host):
            names.setdefault(host.lower(), set()).add(snap)

    for seed_path in sorted(glob.glob(os.path.join(snapshot_root, "*", "01_seed.json"))):
        snap_dir = os.path.dirname(seed_path)
        snap = os.path.basename(snap_dir)
        state_path = os.path.join(snap_dir, "03_state.json")
        if not os.path.exists(state_path):
            continue
        seed = {t["target_id"]: t for t in rows(seed_path, "targets")}
        for r in rows(state_path, "targets", "records"):
            if r.get("mcp_state") not in MCP_PRESENT:
                continue
            t = seed.get(r["target_id"])
            if not t:
                continue
            # authority + aliases: on the host arm the authority is often the IP
            # and the buyable name is only in aliases, so taking one would miss
            # exactly the names this watcher exists to catch.
            for host in [t.get("authority")] + list(t.get("aliases") or []):
                add(host, snap)

        # Population 2. Verdict rows exist only for names that were dark, and a
        # name the pipeline once judged must not fall out of the watch set -
        # losing it means losing continuity on a known finding.
        verdicts_path = os.path.join(snap_dir, "04_verdicts.json")
        if os.path.exists(verdicts_path):
            for r in rows(verdicts_path, "verdicts"):
                add(r.get("host"), snap)

    return {h: sorted(s) for h, s in sorted(names.items())}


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
        out.append({"host": host, "resolution_status": reason,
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
    if previous is None:
        print(f"first run - {len(now)} takeoverable of {current['names_watched']} watched")
        for r in current["takeoverable"]:
            print(f"  {r['verdict']['confidence']:6} {r['verdict']['method']:20} {r['host']}")
        return
    was = {r["host"] for r in previous["takeoverable"]}
    print(f"since {previous['date']}: {len(now)} takeoverable "
          f"({len(now - was)} new, {len(was - now)} resolved) "
          f"of {current['names_watched']} watched")
    by_host = {r["host"]: r for r in current["takeoverable"]}
    for host in sorted(now - was):
        v = by_host[host]["verdict"]
        print(f"  NEW      {v['confidence']:6} {v['method']:20} {host}")
    for host in sorted(was - now):
        print(f"  RESOLVED {'':6} {'':20} {host}")


async def main(contact, progress, resolver=None, client=None, rdap_bootstrap=None,
               cache=None):
    repo = os.path.dirname(os.path.abspath(__file__))
    # Overridable so the test can run against a fixture census in a tmpdir.
    # DARKHOSTS_SNAPSHOT_DIR is the same knob freeze.py uses.
    snapshot_root = os.environ.get("DARKHOSTS_SNAPSHOT_DIR") or os.path.join(repo, "snapshots")
    watch_dir = os.environ.get("DARKHOSTS_WATCH_DIR") or os.path.join(repo, "watch")
    names = watched_names(snapshot_root)
    if not names:
        sys.exit("no MCP names found in snapshots/ - nothing to watch")
    if progress:
        print(f"watching {len(names)} names", file=sys.stderr)

    if resolver is None:
        resolver = dns.asyncresolver.Resolver()
    dns_by_host = await _resolve_all(list(names), resolver, progress)

    # Reuse stage 4's own filter (IP literals, ephemeral tunnels, provider-generic
    # names) rather than restating it - one name at a time, because _dark_hosts
    # judges each independently and that is the property we want here too.
    dark = [d for host, dns_result in sorted(dns_by_host.items())
            for d in s4_takeover._dark_hosts({host: dns_result})]
    if progress:
        print(f"{len(dark)} dark, judging", file=sys.stderr)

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

    current = {
        "date": datetime.date.today().isoformat(),
        "names_watched": len(names),
        "dark": len(dark),
        "sources": {h: names[h] for h in sorted({r["host"] for r in judged})},
        "takeoverable": [r for r in judged if r["verdict"]["takeoverable"]],
        "dark_not_takeoverable": [r for r in judged if not r["verdict"]["takeoverable"]],
    }
    out_path = os.path.join(watch_dir, f"{current['date']}.json")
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
