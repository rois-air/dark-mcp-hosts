"""Generator for D52's committed synthetic snapshot fixture (mirrors D22's
own precedent, analysis_snapshot_d22_extra/generate_fixtures.py).

D52 needs a host whose per-PORT `resolution_status`/`host_dark_reason`
agreement flips between ports while its per-HOST (any-port) aggregate does
not, to prove `dark_field_disagreement` compares at the declared host grain
rather than counting a host as "disagreeing" merely because one of its rows
does. `mixed-ports.example` carries exactly that: port 443 agrees dark on
both fields, port 8443 is field-only-dark - so at the host grain BOTH fields
say "dark" (status_any=True from :443, field_any=True from either port), no
disagreement at all, but a row-grain comparison would flag the :8443 row and
miscount this host as disagreeing.

Plus one status-only and one field-only single-port host, so this fixture
also exercises a genuine host-level disagreement in each direction.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d52_grain",
    "taken_at": "2026-08-22",
    "why": "Synthetic fixture for D52 - a multi-port host whose per-port "
           "resolution_status/host_dark_reason agreement flips while its "
           "host-grain aggregate does not, so dark_field_disagreement's "
           "'disagreement' count must be taken at the host grain, not the "
           "row (host,port) grain.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D52 dark field disagreement grain synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 4,
        "source_counts": {"shodan": 4},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

_TARGETS = [
    ("status-only-dark.example", 443),
    ("field-only-dark.example", 443),
    ("mixed-ports.example", 443),
    ("mixed-ports.example", 8443),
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
    "evidence": {"reason": "fixture"}, "framework": None,
    "cors_scope": None, "oauth_resource_metadata": None, "oauth_implied_host": None,
    "oauth_implied_path": None, "modern_supported_versions": None,
    "protocol_version": None, "protocol_version_source": None,
    "protocol_version_offered": None,
}


def _state(host, port, resolution_status, liveness, mcp_state, dark_hosts):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": resolution_status, "liveness": liveness,
        "mcp_state": mcp_state, "dark_hosts": dark_hosts, **_STATE_DEFAULTS,
    }


STATE = [
    # status_any=True, field_any=False -> a real host-grain disagreement.
    _state("status-only-dark.example", 443, "NO_DNS", "NO_DNS", "UNREACHABLE", []),
    # status_any=False, field_any=True -> a real host-grain disagreement.
    _state("field-only-dark.example", 443, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED",
           [{"host": "field-only-dark.example", "reason": "DANGLING_CNAME"}]),
    # :443 agrees dark on both fields -> status_any=True, field_any=True from this row alone.
    _state("mixed-ports.example", 443, "NO_DNS", "NO_DNS", "UNREACHABLE",
           [{"host": "mixed-ports.example", "reason": "NO_DNS"}]),
    # :8443 is field-only-dark FOR THIS ROW - a row-grain comparison flags
    # this row as disagreeing, but the host already agrees dark via :443, so
    # the host-grain aggregate (status_any=True, field_any=True) does not.
    _state("mixed-ports.example", 8443, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED",
           [{"host": "mixed-ports.example", "reason": "DANGLING_CNAME"}]),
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
