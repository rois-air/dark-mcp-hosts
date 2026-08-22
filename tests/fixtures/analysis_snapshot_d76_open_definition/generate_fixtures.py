"""Generator for D76's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d48_paas_dedup/generate_fixtures.py's own
precedent).

D76 found `paas_zone_by_watchlist`'s Open column counting only
`mcp_state = 'MCP_OPEN'`, while the page's own access axis (derive.py's
`OPEN_STATES`) defines access='OPEN' as MCP_OPEN OR MCP_OPEN_UNCONFIRMED -
the exact same word "Open" rendered on the exact same page's Access band,
and the exact filter `/targets?access=OPEN` a reader is invited to cross-
check against. This fixture puts one MCP_OPEN_UNCONFIRMED host - never a
plain MCP_OPEN one - on each of the six zones the real census disagreed on
(koyeb.app, workers.dev, up.railway.app, fly.dev, zeabur.app,
azurecontainerapps.io), so the old definition reads 0 there while the
access axis (and the fixed column) reads 1:

  old (MCP_OPEN only):      open_count == 0 for all six zones
  fixed (access='OPEN'):    open_count == 1 for all six zones

netlify.app carries a plain MCP_OPEN host as a non-regression control - both
definitions already agree there (1 either way), so it must never appear
among the mismatching zones. Every other ZONE_WATCHLIST zone is unprobed
(0 vs 0), which also can't mismatch - the six named zones are the only ones
this fixture can make a pre-fix test fail on.

Single arm ('shodan'), deterministic - no randomness/timestamps. No
SHA256SUMS file: absence renders as `not_verifiable`, never an error
(analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d76_open_definition",
    "taken_at": "2026-08-23",
    "why": "Synthetic fixture for D76's PaaS-zone watchlist Open-column "
           "definition fix - one MCP_OPEN_UNCONFIRMED host per disagreeing "
           "zone, plus one plain-MCP_OPEN control zone.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D76 PaaS-zone watchlist open-definition mismatch",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"],
        "targets": 7,
        "source_counts": {"shodan": 7},
    },
}

_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}

_MISMATCH_HOSTS = [
    "unconfirmed1.workers.dev",
    "unconfirmed1.koyeb.app",
    "unconfirmed1.up.railway.app",
    "unconfirmed1.fly.dev",
    "unconfirmed1.zeabur.app",
    "unconfirmed1.azurecontainerapps.io",
]
_CONTROL_HOST = "confirmed1.netlify.app"

_TARGETS = [(host, 443) for host in _MISMATCH_HOSTS] + [(_CONTROL_HOST, 443)]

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


STATE = [_state(host, 443, "ALIVE_MCP", "MCP_OPEN_UNCONFIRMED") for host in _MISMATCH_HOSTS]
STATE.append(_state(_CONTROL_HOST, 443, "ALIVE_MCP", "MCP_OPEN"))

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
