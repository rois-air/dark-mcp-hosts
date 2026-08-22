"""Generator for D52's seed-less-caveat grain-naming fixture pair (mirrors
D23's own precedent, analysis_snapshot_d23_orphan/generate_fixtures.py).

Two snapshots so the SAME corrupted-shaped seed-less (host,port) pair is
observed by two different runs - `total` (the per-observation row count
`state` counts one per run that saw it) then differs from `distinct_count`
(the number of distinct pairs) not just by having one MORE row than pairs,
but by mixing a pair seen twice with a second, unrelated pair seen once:

  analysis_snapshot_d52_seedless_a: 1 ordinary target, 1 corrupted seed-less
    pair ("guutit.appmcp:443" - a hostname with a probed path word glued on
    with no separator), 1 unexplained seed-less pair ("weird-host.example:443")
  analysis_snapshot_d52_seedless_b: 1 ordinary target, the SAME corrupted
    seed-less pair observed again

So across both: total=3 (per-observation rows), distinct_count=2 (distinct
pairs), corrupted=1 distinct pair, unexplained=1 distinct pair - exactly the
shape that exposed the mid-sentence grain switch this story fixes ("14 of
them" / "the remaining 2", where 19-14 is 5, not 2, because 14/2 are counted
over `distinct`, not `total`). This is generator B; run BOTH scripts to
regenerate both directories.
"""
import json
import os

HERE = os.path.dirname(__file__)
SNAPSHOT = "analysis_snapshot_d52_seedless_a"

MANIFEST = {
    "snapshot": SNAPSHOT,
    "taken_at": "2026-08-22",
    "why": "D52 fixture (part A of 2): a seed-less corrupted pair and a "
           "seed-less unexplained pair, so the seed-less caveat's "
           "'total'/'distinct'/'corrupted'/'unexplained' figures are not "
           "all equal to each other - see analysis_snapshot_d52_seedless_b "
           "for the second observation of the same corrupted pair.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D52 seedless caveat grain naming (part A)",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 1,
        "source_counts": {"shodan": 1},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

# Only the ordinary target gets a seed row - the other two are seed-less by
# construction.
SEED = [
    {
        "target_id": "ordinary-a.example:443", "authority": "ordinary-a.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
]

_STATE_DEFAULTS = {
    "evidence": {"reason": "fixture"}, "framework": None, "dark_hosts": [],
    "cors_scope": None, "oauth_resource_metadata": None, "oauth_implied_host": None,
    "oauth_implied_path": None, "modern_supported_versions": None,
    "protocol_version": None, "protocol_version_source": None,
    "protocol_version_offered": None,
}


def _state(host, port, resolution_status, liveness, mcp_state):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": resolution_status, "liveness": liveness,
        "mcp_state": mcp_state, **_STATE_DEFAULTS,
    }


STATE = [
    _state("ordinary-a.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    # Corrupted shape: a probed path word ("mcp") glued onto the hostname
    # with no separator - matches derivations._PROBED_PATH_WORDS.
    _state("guutit.appmcp", 443, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED"),
    # Does not match that shape - cause not established.
    _state("weird-host.example", 443, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED"),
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
