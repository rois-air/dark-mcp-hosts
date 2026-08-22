"""Generator for D52's seed-less-caveat grain-naming fixture pair, part B -
see analysis_snapshot_d52_seedless_a/generate_fixtures.py for the full
rationale. This snapshot re-observes the SAME corrupted seed-less pair
("guutit.appmcp:443") a second run saw, so `total` (per-observation rows)
counts it twice while `distinct_count` (distinct pairs) still counts it once.
"""
import json
import os

HERE = os.path.dirname(__file__)
SNAPSHOT = "analysis_snapshot_d52_seedless_b"

MANIFEST = {
    "snapshot": SNAPSHOT,
    "taken_at": "2026-08-22",
    "why": "D52 fixture (part B of 2): re-observes the same corrupted "
           "seed-less pair as analysis_snapshot_d52_seedless_a, so `total` "
           "(rows) and `distinct_count` (pairs) diverge by more than one.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D52 seedless caveat grain naming (part B)",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 1,
        "source_counts": {"shodan": 1},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-06T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

SEED = [
    {
        "target_id": "ordinary-b.example:443", "authority": "ordinary-b.example",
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
    _state("ordinary-b.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    _state("guutit.appmcp", 443, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED"),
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
