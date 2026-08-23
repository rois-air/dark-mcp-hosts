"""Generator for D96's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d76_open_definition/generate_fixtures.py's
own precedent).

D96 found that `paas_zone_by_watchlist`'s Open column and
`/targets?access=OPEN` can disagree even after D76's state-definition fix,
because they are counted at two different GRAINS: the zone card counts a
host Open if ANY of its ports has access='OPEN' (it reads `inventory_derived`,
one row per port), while `/targets?access=OPEN` reads `inventory_host_derived`,
which rolls each host up to its single STRONGEST port
(`inventory._STATE_STRENGTH_SQL`, ties broken by the lowest port number) and
shows OPEN only when that one port is OPEN.

D76's own fixture cannot express this gap: every host in it is single-port,
so "any port" and "strongest port" are the same port. This fixture adds one
multi-port host, `shadowed.azurecontainerapps.io`, whose lower-numbered port
(:443) is MCP_AUTH_PROTECTED (access=AUTH_GATED) and whose higher-numbered
port (:8443) is MCP_OPEN (access=OPEN) - both tie at the same mcp_confidence
STRENGTH, so the rollup keeps the :443 row (lower port wins the tie) and the
host's rolled-up access is AUTH_GATED, never OPEN:

  funnel "Open" cell (any port OPEN):           1 (the host has an OPEN port)
  /targets?access=OPEN&paas_zone=... host rows: 0 (the winning port is AUTH_GATED)

`probed` and `mcp_present` do NOT diverge on this host: the rollup always
keeps a host's single strongest mcp_confidence tier, and CONFIRMED (which
both MCP_AUTH_PROTECTED and MCP_OPEN belong to) is exactly what "any port
present" already agrees on. Only the OPEN-vs-AUTH_GATED split inside that one
CONFIRMED tier can pick a different port than "any port open" would.

Single arm ('shodan'), deterministic - no randomness/timestamps. No
SHA256SUMS file: absence renders as `not_verifiable`, never an error
(analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d96_open_grain_mismatch",
    "taken_at": "2026-08-23",
    "why": "Synthetic fixture for D96 - a multi-port host whose OPEN port is "
           "shadowed by a stronger-tied AUTH_GATED port at a lower port "
           "number, so the PaaS zone card's any-port 'Open' count diverges "
           "from /targets?access=OPEN's strongest-port host rollup.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D96 PaaS-zone Open column grain mismatch",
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

_HOST = "shadowed.azurecontainerapps.io"
_TARGETS = [(_HOST, 443), (_HOST, 8443)]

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
    _state(_HOST, 443, "MCP_AUTH_PROTECTED"),
    _state(_HOST, 8443, "MCP_OPEN"),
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
