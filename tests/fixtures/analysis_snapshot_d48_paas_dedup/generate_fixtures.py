"""Generator for D48's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d22_extra/generate_fixtures.py's own
precedent).

D48 found `paas_zone_by_watchlist`/`paas_zone_mcp_present_by_arm` counting
PROBE TARGETS (rows) while calling the result "names" - a name probed on
more than one port (the real census's censys_web 80+443 pair) was counted
once per port. This fixture reproduces that shape at watchlist scale: one
host (`dedup1.workers.dev`) probed on two ports, both MCP-present, plus a
second distinct MCP-present host and a third probed-but-not-MCP host in the
same zone - so the target-grain and name-grain counts for `workers.dev`
provably differ:

  target grain (the old, wrong count): probed 4, mcp_present 3, open 2
  name grain   (the fix):               probed 3, mcp_present 2, open 1

It also carries one host on a PAAS zone that is NOT on the watchlist
(`leaky.appspot.com` - `appspot.com` is one of the six extra-watchlist
zones D48 found silently included by the old, unfiltered by-arm query) -
proving the by-arm progression's added watchlist filter actually excludes
it rather than only reordering it.

Single arm ('shodan') - this fixture is not meant to exercise the
by-arm progression's climb/no-climb question (analysis_snapshot_d06_registry
+ analysis_snapshot_d06_web already does, being two arms), only the
target-vs-name grain and watchlist-scope questions.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d48_paas_dedup",
    "taken_at": "2026-08-22",
    "why": "Synthetic fixture for D48's target-vs-name grain fix on the "
           "PaaS-zone watchlist card - one host on two ports plus two more "
           "single-port hosts in the same watchlist zone.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D48 PaaS-zone watchlist target-vs-name dedup",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 5,
        "source_counts": {"shodan": 5},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

_TARGETS = [
    ("dedup1.workers.dev", 443),
    ("dedup1.workers.dev", 80),
    ("dedup2.workers.dev", 443),
    ("quiet.workers.dev", 443),
    ("leaky.appspot.com", 443),
]

SEED = [
    {
        "target_id": f"{host}:{port}", "authority": host, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {}, "ssl": None,
    }
    for host, port in _TARGETS
]

_STATE_DEFAULTS = {
    "cors_scope": None, "dark_hosts": [], "evidence": {"reason": "fixture"},
    "framework": None, "modern_supported_versions": None,
    "oauth_implied_host": None, "oauth_implied_path": None,
    "oauth_resource_metadata": None, "protocol_version": None,
    "protocol_version_offered": None, "protocol_version_source": None,
}


def _state(host, port, resolution_status, mcp_state):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": resolution_status, "liveness": "HTTP_OK",
        "mcp_state": mcp_state, **_STATE_DEFAULTS,
    }


STATE = [
    _state("dedup1.workers.dev", 443, "ALIVE_MCP", "MCP_OPEN"),
    _state("dedup1.workers.dev", 80, "ALIVE_MCP", "MCP_OPEN"),
    _state("dedup2.workers.dev", 443, "ALIVE_MCP", "MCP_AUTH_PROTECTED"),
    _state("quiet.workers.dev", 443, "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED"),
    _state("leaky.appspot.com", 443, "ALIVE_MCP", "MCP_OPEN"),
]

VERDICTS = []


def main():
    with open(os.path.join(HERE, "MANIFEST.json"), "w") as f:
        json.dump(MANIFEST, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "01_seed.json"), "w") as f:
        json.dump(SEED, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "03_state.json"), "w") as f:
        json.dump(STATE, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "04_verdicts.json"), "w") as f:
        json.dump(VERDICTS, f, indent=2, sort_keys=True)
        f.write("\n")
    open(os.path.join(HERE, "02_captures.jsonl"), "w").close()


if __name__ == "__main__":
    main()
