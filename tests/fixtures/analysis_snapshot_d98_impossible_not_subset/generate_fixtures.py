"""Generator for D98's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d22_extra/generate_fixtures.py's own
precedent).

D98: `dark_field_disagreement`'s `impossible_handshake_marked_dark` bucket
must be a SUBSET of its `disagreement` bucket - the caveat built on top of it
literally says "of those [disagreeing hosts], N are impossible". Both were
host-grain aggregates after D52 EXCEPT `impossible_handshake_marked_dark`,
which stayed on the raw per-(host,port) predicate. This fixture reproduces
the gap with a multi-port host:

  status-only-dark.example      dark by resolution_status only (disagrees,
                                 not impossible) - baseline sanity check
  impossible-handshake.example  dark by host_dark_reason only, AND impossible
                                 (HTTP_OK + MCP_AUTH_PROTECTED) - single port,
                                 genuinely inside BOTH buckets
  shadowed-impossible.example   TWO ports: :443 alone looks impossible
                                 (HTTP_OK + MCP_AUTH_PROTECTED, dark_hosts
                                 claims NO_DNS), but :8443 also marks the host
                                 dark under BOTH fields - so the host's own
                                 host_agg AGREES (status_any == field_any ==
                                 1) and the host must NOT appear in
                                 `disagreement`. Pre-D98 it still appeared in
                                 `impossible_handshake_marked_dark`, off its
                                 lone :443 row - exactly the "50th host" the
                                 story names, reproduced at testable scale.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. No SHA256SUMS file: absence
renders as `not_verifiable`, never an error (analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d98_impossible_not_subset",
    "taken_at": "2026-08-23",
    "why": "Synthetic fixture for D98 - impossible_handshake_marked_dark must "
           "be a host-grain SUBSET of disagreement; a multi-port host whose "
           "second port agrees dark on both fields must not leak into the "
           "impossible bucket off its first port alone.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D98 impossible-not-subset synthetic snapshot",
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

SEED = [
    {
        "target_id": "status-only-dark.example:443", "authority": "status-only-dark.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
    {
        "target_id": "impossible-handshake.example:443", "authority": "impossible-handshake.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
    {
        "target_id": "shadowed-impossible.example:443", "authority": "shadowed-impossible.example",
        "port": 443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
    {
        "target_id": "shadowed-impossible.example:8443", "authority": "shadowed-impossible.example",
        "port": 8443, "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_SOURCE], "meta": {}, "ssl": None,
    },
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
    _state("status-only-dark.example", 443, "NO_DNS", "NO_DNS", "UNREACHABLE", []),
    _state("impossible-handshake.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_AUTH_PROTECTED",
           [{"host": "impossible-handshake.example", "reason": "NO_DNS"}]),
    _state("shadowed-impossible.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_AUTH_PROTECTED",
           [{"host": "shadowed-impossible.example", "reason": "NO_DNS"}]),
    _state("shadowed-impossible.example", 8443, "NO_DNS", "NO_DNS", "UNREACHABLE",
           [{"host": "shadowed-impossible.example", "reason": "NO_DNS"}]),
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
