"""Generator for D08's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d09/generate_fixtures.py's own precedent).

The funnel screen (D08) needs at least one target in every mcp_confidence
band and every access band to prove "both grains appear on every band" holds
generally, not only for the bands the other fixtures happen to populate.
tests/fixtures/analysis_snapshot_d06_registry + _d06_web + analysis_snapshot_d09
already cover CONFIRMED/NONE/INDICATED confidence and OPEN/AUTH_GATED/UNREACHED
access; this fixture supplies the two still missing: PROBABLE confidence
(MCP_OPEN_UNCONFIRMED) and DISABLED access (MCP_PRESENT_DISABLED).

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d08_extra",
    "taken_at": "2026-08-18",
    "why": "Synthetic fixture for the funnel screen (D08) - supplies the "
           "PROBABLE confidence and DISABLED access bands the other "
           "fixtures don't populate.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D08 funnel screen synthetic snapshot",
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
        "target_id": "probable1.example:443", "authority": "probable1.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
    {
        "target_id": "disabled1.example:443", "authority": "disabled1.example",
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
        "target_id": "probable1.example:443", "host": "probable1.example", "port": 443,
        "resolution_status": "ALIVE_MCP", "liveness": "HTTP_OK",
        "mcp_state": "MCP_OPEN_UNCONFIRMED", **_STATE_DEFAULTS,
    },
    {
        "target_id": "disabled1.example:443", "host": "disabled1.example", "port": 443,
        "resolution_status": "ALIVE_MCP", "liveness": "HTTP_OK",
        "mcp_state": "MCP_PRESENT_DISABLED", **_STATE_DEFAULTS,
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
