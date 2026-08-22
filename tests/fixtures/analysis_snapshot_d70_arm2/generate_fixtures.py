"""Generator for D70's cross-arm dedup-attribution fixture pair, part 2 of 2 -
see analysis_snapshot_d70_arm1/generate_fixtures.py for the full explanation.

This is the later arm ("armnew"): re-probes shift.workers.dev (now
NOT_MCP_UNVERIFIED - dedup's "latest observation wins" makes this the row
`inventory_derived` keeps, stripping the older arm's own MCP_OPEN finding
for the same host) and adds a second, unrelated host fresh.workers.dev
(MCP_OPEN).
"""
import json
import os

HERE = os.path.dirname(__file__)
SNAPSHOT = "analysis_snapshot_d70_arm2"

MANIFEST = {
    "snapshot": SNAPSHOT,
    "taken_at": "2026-08-15",
    "why": "D70 fixture (part 2 of 2): a later arm re-probes one of the "
           "older arm's hosts and finds it no longer MCP-present, plus one "
           "host of its own - see analysis_snapshot_d70_arm1 for the "
           "earlier observation this reassigns under dedup.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D70 cross-arm PaaS-zone dedup attribution (part 2)",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["armnew"],
        "targets": 2,
        "source_counts": {"armnew": 2},
    },
}

_SOURCE = {
    "source": "armnew", "observed_at": "2026-08-15T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

_TARGETS = [
    ("shift.workers.dev", 443),
    ("fresh.workers.dev", 443),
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
    _state("shift.workers.dev", 443, "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED"),
    _state("fresh.workers.dev", 443, "ALIVE_MCP", "MCP_OPEN"),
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
