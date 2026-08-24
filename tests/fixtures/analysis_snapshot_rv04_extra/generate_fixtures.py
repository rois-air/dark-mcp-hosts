"""Generator for RV04's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d08_extra/generate_fixtures.py's own precedent).

RV04 drops the funnel's Access pane and replaces it with a per-tier mcp_state
breakdown inside the MCP confidence pane. The Access pane's own UNREACHED band
used to merge MCP_PRESENT_UNREACHED (seed evidence only, INDICATED tier) with
MCP_ENDPOINT_PROBE_FAILED (we probed, MCP proof tokens present, the endpoint
probe failed, PROBABLE tier) into one band. No other committed fixture carries
a MCP_ENDPOINT_PROBE_FAILED row at all, so this fixture supplies one alongside
a MCP_PRESENT_UNREACHED row - the exact pair the acceptance criterion needs to
prove they render as separate named states in separate confidence tiers,
never merged.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_rv04_extra",
    "taken_at": "2026-08-24",
    "why": "Synthetic fixture for RV04 - supplies a MCP_ENDPOINT_PROBE_FAILED "
           "row alongside a MCP_PRESENT_UNREACHED row, the pair the dropped "
           "Access pane's UNREACHED band used to merge.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: RV04 funnel confidence breakdown synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 2,
        "source_counts": {"shodan": 2},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

SEED = [
    {
        "target_id": "probefailed1.example:443", "authority": "probefailed1.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
    {
        "target_id": "unreached1.example:443", "authority": "unreached1.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
]

_STATE_DEFAULTS = {
    "evidence": {"reason": "fixture"}, "dark_hosts": [], "framework": None,
    "cors_scope": None, "oauth_resource_metadata": None, "oauth_implied_host": None,
    "oauth_implied_path": None, "modern_supported_versions": None,
    "protocol_version": None, "protocol_version_source": None,
    "protocol_version_offered": None,
}

STATE = [
    {
        "target_id": "probefailed1.example:443", "host": "probefailed1.example", "port": 443,
        "resolution_status": "ALIVE_MCP", "liveness": "HTTP_OK",
        "mcp_state": "MCP_ENDPOINT_PROBE_FAILED", **_STATE_DEFAULTS,
    },
    {
        "target_id": "unreached1.example:443", "host": "unreached1.example", "port": 443,
        "resolution_status": "ALIVE_NOT_MCP", "liveness": "TLS_ONLY",
        "mcp_state": "MCP_PRESENT_UNREACHED", **_STATE_DEFAULTS,
    },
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
