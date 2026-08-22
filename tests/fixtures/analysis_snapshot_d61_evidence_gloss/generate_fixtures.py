"""Generator for D61's committed synthetic snapshot fixture - offline, run
by hand (mirrors analysis_snapshot_d50_residue_paths/generate_fixtures.py's
own precedent).

D61 restored the funnel's "N targets answered HTTP but showed no MCP"
evidence-tier table's per-row .gloss (naming why the weak tiers are
innocuous) and <code> markup (around the machine tokens) that mockup.html
and DASHBOARD.md both approve but the shipped render had dropped. Neither
of `analysis_snapshot_d06_web`/`analysis_snapshot_d09` (the fixtures the
existing evidence-tier tests already load) carries a CORS-tier row, so this
fixture adds one alongside a response-body row and an endpoint_type=MCP row
- the three rows D61's acceptance criteria name - at the smallest size that
exercises all three without perturbing any hardcoded count in the existing
fixture set.

Single arm ('censys') - not meant to exercise anything about arms. No
SHA256SUMS file: absence renders as `not_verifiable`, never an error
(analysis/load.py). No captures: no test here reads the residue
path-distribution caveat.
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d61_evidence_gloss",
    "taken_at": "2026-08-22",
    "why": "Synthetic fixture for D61 - one NOT_MCP_UNVERIFIED target per "
           "evidence-tier description that needs a .gloss or <code> "
           "restored (response body, CORS mcp-session-id, Censys "
           "endpoint_type=MCP).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D61 evidence-tier gloss/code rows",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["censys"], "targets": 3,
        "source_counts": {"censys": 3},
    },
}

# (host, evidence) - each matches exactly one branch of
# analysis/derivations.py's `_DESCRIPTION_CASE_SQL`.
_TARGETS = [
    ("gloss-body.example", "low: modelcontextprotocol in response body"),
    ("gloss-cors.example", "low: CORS headers advertise mcp-session-id, no endpoint found"),
    ("gloss-endpoint.example", "high: censys typed endpoint_type=MCP"),
]


def _src(evidence):
    return {"source": "censys", "observed_at": "2026-08-05T00:00:00Z", "evidence": evidence, "query": None}


SEED = [
    {
        "target_id": f"{host}:443", "authority": host, "port": 443, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_src(evidence)],
        "meta": {}, "ssl": None,
    }
    for host, evidence in _TARGETS
]

_STATE_DEFAULTS = {
    "cors_scope": None, "dark_hosts": [], "evidence": {"reason": "fixture"},
    "framework": None, "modern_supported_versions": None,
    "oauth_implied_host": None, "oauth_implied_path": None,
    "oauth_resource_metadata": None, "protocol_version": None,
    "protocol_version_offered": None, "protocol_version_source": None,
}


def _state(host):
    return {
        "target_id": f"{host}:443", "host": host, "port": 443,
        "resolution_status": "ALIVE_NOT_MCP", "liveness": "HTTP_OK",
        "mcp_state": "NOT_MCP_UNVERIFIED", **_STATE_DEFAULTS,
    }


STATE = [_state(host) for host, _evidence in _TARGETS]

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
    with open(os.path.join(HERE, "02_captures.jsonl"), "w") as f:
        pass


if __name__ == "__main__":
    main()
