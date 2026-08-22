"""Generator for D62's committed synthetic snapshot fixture - offline, run
by hand (mirrors analysis_snapshot_d61_evidence_gloss/generate_fixtures.py's
own precedent).

D62: targets.py's port-expand sub-rows render `resolution_status` bare -
mcp_state already gets a gloss via derive.STATE_GLOSS but resolution_status
has no gloss map at all. The existing D09/D49-combination fixtures carry
only ONE multi-port host (multi.example, 2 ports, both ALIVE_*), which
can't exercise all five resolution_status values across "at least three
expanded multi-port hosts" (this story's own acceptance criterion) without
perturbing hardcoded counts several unrelated tests depend on - so, as D61
did for the evidence-tier gloss, this is a new isolated fixture rather than
a mutation of a shared one.

Three multi-port hosts, covering all five resolution_status values between
them (ALIVE_MCP repeats once, deliberately, to prove the SECOND occurrence
of an already-seen token does not repeat its gloss).

Single arm ('shodan') - not meant to exercise anything about arms. No
SHA256SUMS file: absence renders as `not_verifiable`, never an error
(analysis/load.py). No captures: no test here reads endpoint_path/protocol
evidence, only the resolution_status cell itself.
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d62_resolution_gloss",
    "taken_at": "2026-08-22",
    "why": "Synthetic fixture for D62 - three multi-port hosts spanning all "
           "five resolution_status values, to prove the port-expand "
           "sub-row glosses each on first use.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D62 resolution_status gloss rows",
    "stages_run": [1, 2, 3],
    "seed": {
        "sources": ["shodan"], "targets": 6,
        "source_counts": {"shodan": 6},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

# (host, port, resolution_status, liveness, mcp_state) - three hosts, two
# ports each, covering ALIVE_MCP / ALIVE_NOT_MCP / NO_DNS / DANGLING_CNAME /
# DEAD_A_RECORD between them.
_ROWS = [
    ("mp-alive.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    ("mp-alive.example", 8080, "ALIVE_NOT_MCP", "HTTP_OK", "NOT_MCP_UNVERIFIED"),
    ("mp-dark.example", 443, "NO_DNS", "NO_DNS", "UNREACHABLE"),
    ("mp-dark.example", 8080, "DANGLING_CNAME", "NO_DNS", "UNREACHABLE"),
    ("mp-dead.example", 443, "DEAD_A_RECORD", "DEAD_A_RECORD", "UNREACHABLE"),
    ("mp-dead.example", 9000, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
]


def _seed_row(host, port):
    return {
        "target_id": f"{host}:{port}", "authority": host, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {}, "ssl": None,
    }


def _state_row(host, port, resolution_status, liveness, mcp_state):
    dark_hosts = (
        [{"host": host, "reason": resolution_status}]
        if resolution_status in ("NO_DNS", "DANGLING_CNAME", "DEAD_A_RECORD")
        else []
    )
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "fixture"}, "dark_hosts": dark_hosts,
        "liveness": liveness, "mcp_state": mcp_state,
        "framework": None, "cors_scope": None,
        "oauth_resource_metadata": None, "oauth_implied_host": None,
        "oauth_implied_path": None, "modern_supported_versions": None,
        "protocol_version": None, "protocol_version_source": None,
        "protocol_version_offered": None,
    }


SEED = [_seed_row(host, port) for host, port, *_ in _ROWS]
STATE = [_state_row(*row) for row in _ROWS]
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
