"""Generator for D22's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d08_extra/generate_fixtures.py's own
precedent).

D22 needs rows where `resolution_status` and `dark_hosts` (the per-alias
`host_dark_reason` list s3_classify.py writes) disagree on which names are
dark, plus the "impossible" case named in the story: a record whose own
`liveness`/`mcp_state` say it completed an HTTP_OK MCP handshake while its
own `dark_hosts` entry claims the name has no DNS record. The real example
(from the 08-13 run) is `ascap.mv.technology` - not used here because every
committed fixture hostname is synthetic (.example), never a real one; this
fixture reproduces the same shape under a synthetic name instead.

Five hosts, exercising every corner of the 2x2 (dark-by-resolution_status x
dark-by-host_dark_reason) plus the impossible subset:

  status-only-dark.example     dark by resolution_status only
  field-only-dark.example      dark by host_dark_reason only, NOT impossible
                                (liveness != HTTP_OK)
  impossible-handshake.example dark by host_dark_reason only, AND impossible
                                (HTTP_OK + MCP_AUTH_PROTECTED)
  agree-dark.example           dark by both fields (agreement, sanity check)
  agree-alive.example          dark by neither field (agreement, sanity check)

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d22_extra",
    "taken_at": "2026-08-21",
    "why": "Synthetic fixture for the dark-rung field disagreement (D22) - "
           "resolution_status vs dark_hosts/host_dark_reason, including the "
           "impossible handshake-while-dark case.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D22 dark field disagreement synthetic snapshot",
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

_HOSTS = [
    "status-only-dark.example",
    "field-only-dark.example",
    "impossible-handshake.example",
    "agree-dark.example",
    "agree-alive.example",
]

SEED = [
    {
        "target_id": f"{host}:443", "authority": host, "port": 443, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {}, "ssl": None,
    }
    for host in _HOSTS
]

_STATE_DEFAULTS = {
    "evidence": {"reason": "fixture"}, "framework": None,
    "cors_scope": None, "oauth_resource_metadata": None, "oauth_implied_host": None,
    "oauth_implied_path": None, "modern_supported_versions": None,
    "protocol_version": None, "protocol_version_source": None,
    "protocol_version_offered": None,
}


def _state(host, resolution_status, liveness, mcp_state, dark_hosts):
    return {
        "target_id": f"{host}:443", "host": host, "port": 443,
        "resolution_status": resolution_status, "liveness": liveness,
        "mcp_state": mcp_state, "dark_hosts": dark_hosts, **_STATE_DEFAULTS,
    }


STATE = [
    _state("status-only-dark.example", "NO_DNS", "NO_DNS", "UNREACHABLE", []),
    _state("field-only-dark.example", "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED",
           [{"host": "field-only-dark.example", "reason": "DANGLING_CNAME"}]),
    _state("impossible-handshake.example", "ALIVE_MCP", "HTTP_OK", "MCP_AUTH_PROTECTED",
           [{"host": "impossible-handshake.example", "reason": "NO_DNS"}]),
    _state("agree-dark.example", "NO_DNS", "NO_DNS", "UNREACHABLE",
           [{"host": "agree-dark.example", "reason": "NO_DNS"}]),
    _state("agree-alive.example", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN", []),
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
