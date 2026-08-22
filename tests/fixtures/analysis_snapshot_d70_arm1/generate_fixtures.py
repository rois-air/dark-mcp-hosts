"""Generator for D70's cross-arm dedup-attribution fixture pair (mirrors
D52's own precedent, analysis_snapshot_d52_seedless_a/b/generate_fixtures.py).

D70: `paas_zone_mcp_present_by_arm` read `inventory_derived` - the
deduplicated union where "latest observation wins" - and grouped the result
by whichever arm's row WON that dedup, not by which arm actually observed a
name. Two snapshots, two arms, one shared host:

  analysis_snapshot_d70_arm1 ("armold", earlier snapshot id): probes
    shift.workers.dev (MCP_OPEN) and steady.workers.dev (MCP_OPEN) - both
    genuinely found MCP-present by this arm.
  analysis_snapshot_d70_arm2 ("armnew", later snapshot id, generator B):
    re-probes the SAME shift.workers.dev and finds it NOT_MCP_UNVERIFIED,
    plus a new host fresh.workers.dev (MCP_OPEN).

Both snapshots carry no captures, so `probe_at` is NULL for every row and
`inventory`'s dedup tie-break (`ORDER BY probe_at DESC, snapshot DESC`)
falls through to the snapshot id alone - "arm2" sorts after "arm1", so
armnew's (not-MCP) row wins shift.workers.dev outright. Read through
`inventory_derived`, armold's own by-arm mcp_present count for
shift.workers.dev silently drops to 0 (it never observed a "loss" - the
row is simply reassigned to armnew), understating armold's true watchlist
count of 2 (shift + steady) as 1 (steady only) - the exact one-directional,
time-ordered bias D70 describes on the real census. Reading `state`
directly (this story's fix) restores armold's own 2.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py). Run BOTH
generate_fixtures.py scripts (arm1 and arm2) to regenerate the pair.
"""
import json
import os

HERE = os.path.dirname(__file__)
SNAPSHOT = "analysis_snapshot_d70_arm1"

MANIFEST = {
    "snapshot": SNAPSHOT,
    "taken_at": "2026-08-05",
    "why": "D70 fixture (part 1 of 2): the older arm's own watchlist "
           "observation, before a later arm's re-probe reassigns one of "
           "its two hosts under dedup - see analysis_snapshot_d70_arm2 "
           "for the re-probe.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D70 cross-arm PaaS-zone dedup attribution (part 1)",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["armold"],
        "targets": 2,
        "source_counts": {"armold": 2},
    },
}

_SOURCE = {
    "source": "armold", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

_TARGETS = [
    ("shift.workers.dev", 443),
    ("steady.workers.dev", 443),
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


def _state(host, port, mcp_state):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": "ALIVE_MCP", "liveness": "HTTP_OK",
        "mcp_state": mcp_state, **_STATE_DEFAULTS,
    }


STATE = [
    _state("shift.workers.dev", 443, "MCP_OPEN"),
    _state("steady.workers.dev", 443, "MCP_OPEN"),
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
