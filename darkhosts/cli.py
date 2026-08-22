"""CLI orchestrator: wires the six stages together with resume + dry-run.

main() inspects which stage files already exist and resumes at the first
missing one, unless overridden by --from-stage/--only-stage/--force.
--dry-run runs the whole pipeline against an offline fixture seed with a
stub resolver/HTTP client/verdict_fn - no outbound connection, no `claude`
subprocess.
"""
import argparse
import gzip
import json
import logging
import os
import shutil
import sys
import tempfile
import time

import dns.resolver
import httpx

from . import config
from .stages import s1_seed, s2_probe, s3_classify, s4_takeover, s5_llm, s6_output
from .rdap_cache import RdapCache

logger = logging.getLogger(__name__)

# Stages that open an outbound connection and therefore require --contact.
LIVE_STAGES_NEEDING_CONTACT = {2, 4}


def _first_missing_stage():
    for n in range(1, 7):
        if not os.path.exists(config.STAGE_FILES[f"{n:02d}"]):
            return n
    return 6


def _stages_to_run(args):
    if args.only_stage:
        return [args.only_stage]
    if args.from_stage:
        start = args.from_stage
    elif args.force:
        start = 1
    else:
        start = _first_missing_stage()
    return list(range(start, 7))


def build_parser():
    parser = argparse.ArgumentParser(prog="darkhosts")
    parser.add_argument("--contact", help="research contact address (required for stages 2/4)")
    parser.add_argument("--seed", help="path to the shodan-download .json.gz (or .json) export")
    parser.add_argument("--seed-crtsh",
                         help="path to dark-mcp-domains' cached data/02_domains.json "
                              "(never fetched live from here - one owner per source)")
    parser.add_argument("--seed-registry",
                         help="path to a saved registry.modelcontextprotocol.io page "
                              "(or a JSON list of pages, in fetch order)")
    parser.add_argument("--seed-registry-scrape",
                         help="path to air/tools/registry_scrape.py's mcp_hosts.jsonl "
                              "(one {\"hostname\",\"url\",\"source\",\"server_name\"} per line)")
    parser.add_argument("--seed-censys",
                         help="path to a `censys search --streaming` NDJSON pull "
                              "(one {\"host\": {...}} object per line)")
    parser.add_argument("--seed-censys-web", action="append", metavar="PATH",
                         help="path to a `censys aggregate ... web.hostname` bucket JSON "
                              "(repeatable - the harvest writes one file per leaf)")
    parser.add_argument("--from-stage", type=int, choices=range(1, 7),
                         help="start at this stage number, ignoring the resume check")
    parser.add_argument("--only-stage", type=int, choices=range(1, 7),
                         help="run exactly this stage and nothing else")
    parser.add_argument("--force", action="store_true",
                         help="ignore existing stage files / caches and redo the work")
    parser.add_argument("--dry-run", action="store_true",
                         help="run the whole pipeline offline against a fixture seed")
    parser.add_argument("--drop-honeypots", action=argparse.BooleanOptionalAction,
                         default=True,
                         help="exclude honeypot-tagged seed records (default: on)")
    return parser


def _run_stage(n, contact, seed, force, resolver=None, client=None,
               takeover_client=None, verdict_fn=None, sleep_fn=None,
               rdap_bootstrap=None, timings=None, drop_honeypots=True,
               seed_crtsh=None, seed_registry=None, seed_censys=None,
               seed_censys_web=None, seed_registry_scrape=None, rdap_cache=None):
    timings = timings if timings is not None else {}
    if n == 1:
        s1_seed.run(input_path=seed, drop_honeypots=drop_honeypots,
                    crtsh_path=seed_crtsh, registry_path=seed_registry,
                    censys_path=seed_censys, censys_web_paths=seed_censys_web,
                    registry_scrape_path=seed_registry_scrape)
    elif n == 2:
        s2_probe.run(contact=contact, resolver=resolver, client=client, sleep_fn=sleep_fn)
    elif n == 3:
        s3_classify.run()
    elif n == 4:
        s4_takeover.run(contact=contact, client=takeover_client,
                        rdap_bootstrap=rdap_bootstrap, cache=rdap_cache)
        if rdap_cache is not None:
            rdap_cache.save()
    elif n == 5:
        s5_llm.run(verdict_fn=verdict_fn, force=force)
    elif n == 6:
        s6_output.run(contact=contact, stage_timings=dict(timings))


# ---- dry-run fixtures ------------------------------------------------

_DRY_RUN_CONTACT = "dryrun@example.org"
_DRY_RUN_S3_BODY_PATH = os.path.join(
    config.BASE_DIR, "tests", "fixtures", "http_bodies", "s3_no_bucket.xml")

_DRY_RUN_ALIVE_HOST = "mcp.dryrun-alive.example"
_DRY_RUN_DARK_HOST = "old.dryrun-dark.example"


def _write_dry_run_seed(path):
    """A tiny gzipped-NDJSON shodan-download export, generated on the fly -
    *.json.gz is gitignored (it's how the real seed export stays out of git),
    so there's nothing to check in here; same as T02's inline gzip fixtures.
    """
    records = [
        {"ip_str": "203.0.113.10", "port": 443, "hostnames": [_DRY_RUN_ALIVE_HOST], "ssl": {}},
        {"ip_str": "203.0.113.20", "port": 443, "hostnames": [_DRY_RUN_DARK_HOST], "ssl": {}},
    ]
    with gzip.open(path, "wt") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


async def _no_sleep(seconds):
    return None


class _DryRunResolver:
    """A/AAAA/CNAME plan for the two fixture hosts. Anything unplanned is
    NXDOMAIN, same default a real dead name would produce.
    """

    def __init__(self, plan):
        self._plan = plan

    async def resolve(self, name, rdtype):
        outcome = self._plan.get((name, rdtype), dns.resolver.NXDOMAIN())
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class _DryRunResponse:
    def __init__(self, status_code, headers=None, content=b""):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content
        self.has_redirect_location = False  # the dry-run fixtures never redirect
        self.next_request = None

    async def aiter_bytes(self):
        yield self.content

    async def aiter_lines(self):
        for line in self.content.decode("utf-8", errors="ignore").splitlines():
            yield line

    async def aclose(self):
        pass


class _DryRunRequest:
    def __init__(self, method, url, headers=None, json=None, extensions=None):
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.json = json
        self.extensions = extensions or {}


class _DryRunProbeClient:
    """Stage 2's streamed request client. Unplanned calls raise ConnectError -
    a dead endpoint - so an unanticipated candidate reads as a real dark miss,
    not a live HTTP 404. (Stage 2 now probes every candidate against the seed
    IP, including dark names, so an unplanned 404 would wrongly mark them alive.)

    Mirrors build_request/send (not .stream()) - stage 2 drives its own
    redirect hops through those so every hop passes through the rate bucket.
    """

    def __init__(self, plan):
        self._plan = plan

    def build_request(self, method, url, headers=None, json=None, extensions=None):
        return _DryRunRequest(method, url, headers=headers, json=json, extensions=extensions)

    async def send(self, request, stream=True, follow_redirects=False):
        try:
            resp = self._plan[(request.method, request.url)]
        except KeyError:
            raise httpx.ConnectError("connection refused")
        # Real httpx stamps the response with the request that produced it;
        # stage 2 reads resp.url to record where a redirect chain ended.
        resp.url = httpx.URL(request.url)
        return resp


class _DryRunTakeoverClient:
    """Stage 4's body-confirmation client (GET only)."""

    def __init__(self, plan):
        self._plan = plan

    async def get(self, url, headers=None):
        return self._plan.get(url, _DryRunResponse(404))


def _dry_run_verdict_fn(facts):
    if facts["resolution_status"] == "ALIVE_MCP":
        return {
            "is_plausibly_mcp": True,
            "relevance_reason": "responded with a high-tier MCP fingerprint",
            "priority": "low",
            "one_line_verdict": "still alive - no action needed",
        }
    return {
        "is_plausibly_mcp": True,
        "relevance_reason": "was leaking mcp-session-id, now a dangling CNAME to a claimable S3 bucket",
        "priority": "high",
        "one_line_verdict": "dangling CNAME to an unclaimed S3 bucket - notify the domain owner",
    }


def _dry_run_seams(seed_path):
    alive_host = _DRY_RUN_ALIVE_HOST
    dark_host = _DRY_RUN_DARK_HOST
    bucket_host = "dangling-example-bucket.s3.amazonaws.com"

    resolver = _DryRunResolver({
        (alive_host, "A"): ["203.0.113.10"],
        (alive_host, "AAAA"): dns.resolver.NoAnswer(),
        (alive_host, "CNAME"): dns.resolver.NoAnswer(),
        (dark_host, "A"): dns.resolver.NXDOMAIN(),
        (dark_host, "AAAA"): dns.resolver.NXDOMAIN(),
        (dark_host, "CNAME"): [bucket_host],
        (bucket_host, "CNAME"): dns.resolver.NoAnswer(),
    })

    # Probes are pinned to the seed IP now (the name rides in Host + SNI), so
    # the plan is keyed by the seed IP URL, not the hostname URL. POST initialize
    # is issued first under the T14 ladder, and this fixture's headers alone
    # grade high, so no GET fallback is ever needed.
    probe_client = _DryRunProbeClient({
        ("POST", "https://203.0.113.10:443/mcp"): _DryRunResponse(
            406,
            {"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2", "content-type": "application/json"},
            b'{"jsonrpc": "2.0"}',
        ),
    })

    with open(_DRY_RUN_S3_BODY_PATH, "rb") as f:
        s3_body = f.read()
    takeover_client = _DryRunTakeoverClient({
        f"https://{bucket_host}/": _DryRunResponse(404, content=s3_body),
    })

    return {
        "seed": seed_path,
        "contact": _DRY_RUN_CONTACT,
        "resolver": resolver,
        "client": probe_client,
        "takeover_client": takeover_client,
        "verdict_fn": _dry_run_verdict_fn,
        "sleep_fn": _no_sleep,
        "rdap_bootstrap": {"services": []},  # no TLD supported -> INCONCLUSIVE, zero HTTP calls
    }


def _execute(stages, contact, seed, force, seams, drop_honeypots=True,
             seed_crtsh=None, seed_registry=None, seed_censys=None,
             seed_censys_web=None, seed_registry_scrape=None):
    timings = {}
    for n in stages:
        t0 = time.perf_counter()
        _run_stage(
            n, contact, seed, force,
            resolver=seams["resolver"], client=seams["client"],
            takeover_client=seams["takeover_client"], verdict_fn=seams["verdict_fn"],
            sleep_fn=seams["sleep_fn"], rdap_bootstrap=seams["rdap_bootstrap"],
            timings=timings, drop_honeypots=drop_honeypots,
            seed_crtsh=seed_crtsh, seed_registry=seed_registry,
            seed_censys=seed_censys, seed_censys_web=seed_censys_web,
            seed_registry_scrape=seed_registry_scrape,
            rdap_cache=seams.get("rdap_cache"),
        )
        timings[f"stage_{n:02d}"] = round(time.perf_counter() - t0, 3)
    logger.info("darkhosts: completed stage(s) %s", stages)


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    args = build_parser().parse_args(argv)
    stages = _stages_to_run(args)

    if args.dry_run:
        # A dry-run must NEVER touch the live data/ or out/ cache. Every stage's
        # input/output is redirected into a dedicated, gitignored dryrun/ dir -
        # not just the seed. Previously stages 2-6 defaulted to config.STAGE_FILES,
        # so a dry-run appended fixture rows to the frozen 02_captures.jsonl census
        # and overwrote real state/verdicts (which is how that census was lost).
        # The dir persists after the run (per CLAUDE.md, dry-run output is meant to
        # be inspected) but is wiped fresh at the start of each run so the resume
        # check starts clean and the output is exactly this run's.
        dryrun_dir = config.DRYRUN_DIR
        shutil.rmtree(dryrun_dir, ignore_errors=True)
        os.makedirs(dryrun_dir, exist_ok=True)
        orig_stage_files = config.STAGE_FILES
        orig_seed_stats = config.SEED_STATS_FILE
        config.STAGE_FILES = {
            k: os.path.join(dryrun_dir, os.path.basename(v))
            for k, v in orig_stage_files.items()
        }
        config.SEED_STATS_FILE = os.path.join(dryrun_dir, os.path.basename(orig_seed_stats))
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                seed_path = os.path.join(tmpdir, "dry_run_seed.json.gz")
                _write_dry_run_seed(seed_path)
                seams = _dry_run_seams(seed_path)
                _execute(_stages_to_run(args), seams["contact"], seed_path,
                         args.force, seams, drop_honeypots=args.drop_honeypots)
        finally:
            config.STAGE_FILES = orig_stage_files
            config.SEED_STATS_FILE = orig_seed_stats
        return

    contact, seed = args.contact, args.seed
    if 1 in stages and not (seed or args.seed_crtsh or args.seed_registry
                            or args.seed_censys or args.seed_censys_web
                            or args.seed_registry_scrape):
        print(
            "darkhosts: at least one of --seed / --seed-crtsh / --seed-registry "
            "/ --seed-registry-scrape / --seed-censys / --seed-censys-web "
            "is required to run stage 1",
            file=sys.stderr,
        )
        sys.exit(2)
    if not contact and any(n in LIVE_STAGES_NEEDING_CONTACT for n in stages):
        print(
            "darkhosts: --contact is required for stage 2/4 (they open outbound "
            "connections); none was given",
            file=sys.stderr,
        )
        sys.exit(2)
    seams = {"resolver": None, "client": None, "takeover_client": None,
             "verdict_fn": None, "sleep_fn": None, "rdap_bootstrap": None,
             # Dry-run leaves this unset on purpose: it must not write data/.
             "rdap_cache": RdapCache()}
    _execute(stages, contact, seed, args.force, seams, drop_honeypots=args.drop_honeypots,
             seed_crtsh=args.seed_crtsh, seed_registry=args.seed_registry,
             seed_censys=args.seed_censys, seed_censys_web=args.seed_censys_web,
             seed_registry_scrape=args.seed_registry_scrape)


if __name__ == "__main__":
    main()
