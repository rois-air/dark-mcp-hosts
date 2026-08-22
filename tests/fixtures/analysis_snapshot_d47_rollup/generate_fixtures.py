"""Generator for D47's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot_d22_extra/generate_fixtures.py's own
precedent: no captures/SHA256SUMS needed, absence renders as
`not_verifiable`, never an error - analysis/load.py).

D47's defect: `inventory_host_derived` keeps ONE row per host, the port
chosen by `mcp_state` STRENGTH (inventory.py's `_STATE_STRENGTH_SQL`) - a
ranking that has nothing to do with which port RDAP actually judged, or
which port is the dark one. Reading rdap_status/resolution_status off that
roll-up silently drops a verdict, or a dark determination, that landed on a
port the roll-up didn't keep. Four hosts, each isolating one shape:

  hidden-verdict.example  RDAP verdict (INCONCLUSIVE) sits on the port that
                           LOSES the state-strength rollup (:8085,
                           UNREACHABLE) - the winning port (:443, MCP_OPEN)
                           carries no verdict at all. The real worked
                           example this reproduces: 1.x5s.in.
  dual-verdict.example    BOTH ports carry a verdict, with DIFFERENT
                           statuses - REGISTERED on the losing port (:80),
                           UNREGISTERED on the winning one (:443). Proves the
                           fix picks the most informative status across
                           every port, not just "whichever port a verdict
                           happens to land on" (that would still pick the
                           wrong one here, since the representative port
                           still carries a verdict, just the less
                           informative one).
  hidden-dark.example     Dark (NO_DNS) on the losing port (:8080,
                           UNREACHABLE); the winning port (:443, MCP_OPEN) is
                           alive - so this host is wide-dark at the true
                           port grain but reads as live from the host-grain
                           rollup `resolution_status`, hiding it from any
                           dark-population view built on that column.
  plain-dark.example      Single port, dark, with a REGISTERED verdict - the
                           control case every rollup grain (buggy or fixed)
                           gets right, so the fixture also proves the fix
                           doesn't change what was already correct.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d47_rollup",
    "taken_at": "2026-08-22",
    "why": "Synthetic fixture for the RDAP-coverage/dark-population host-"
           "grain rollup defect (D47) - a verdict or dark determination on a "
           "port that loses inventory_host_derived's mcp_state-strength "
           "rollup must still be counted at the true name grain.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D47 rollup-grain synthetic snapshot",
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

_STATE_DEFAULTS = {
    "evidence": {"reason": "fixture"}, "framework": None,
    "cors_scope": None, "oauth_resource_metadata": None, "oauth_implied_host": None,
    "oauth_implied_path": None, "modern_supported_versions": None,
    "protocol_version": None, "protocol_version_source": None,
    "protocol_version_offered": None,
}


def _seed_row(host, port):
    return {
        "target_id": f"{host}:{port}", "authority": host, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {}, "ssl": None,
    }


def _state_row(host, port, resolution_status, liveness, mcp_state, dark_hosts=None):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": resolution_status, "liveness": liveness,
        "mcp_state": mcp_state, "dark_hosts": dark_hosts or [], **_STATE_DEFAULTS,
    }


def _verdict_row(host, port, resolution_status, rdap_status, takeoverable, review):
    return {
        "target_id": f"{host}:{port}", "host": host,
        "resolution_status": resolution_status, "rdap_status": rdap_status,
        "judged_host": host, "provenance": None, "checked_at": "2026-08-21T00:00:00Z",
        "verdict": {
            "takeoverable": takeoverable, "method": "NONE", "platform": None,
            "confidence": "low", "review": review,
        },
    }


SEED = [
    _seed_row("hidden-verdict.example", 443),
    _seed_row("hidden-verdict.example", 8085),
    _seed_row("dual-verdict.example", 80),
    _seed_row("dual-verdict.example", 443),
    _seed_row("hidden-dark.example", 443),
    _seed_row("hidden-dark.example", 8080),
    _seed_row("plain-dark.example", 443),
]

STATE = [
    # hidden-verdict.example: :443 wins the rollup (MCP_OPEN, strength 4) and
    # carries no verdict; :8085 loses (UNREACHABLE, strength 1) and carries
    # the only verdict this host has.
    _state_row("hidden-verdict.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    _state_row("hidden-verdict.example", 8085, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED"),

    # dual-verdict.example: both ports carry a verdict; :443 wins the rollup.
    _state_row("dual-verdict.example", 80, "ALIVE_NOT_MCP", "UNREACHABLE", "NOT_MCP_UNVERIFIED"),
    _state_row("dual-verdict.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),

    # hidden-dark.example: :443 wins the rollup and is alive; :8080 is the
    # host's own dark port (NO_DNS), a strict loser of the state-strength
    # ranking.
    _state_row("hidden-dark.example", 443, "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    _state_row("hidden-dark.example", 8080, "NO_DNS", "NO_DNS", "UNREACHABLE",
               dark_hosts=[{"host": "hidden-dark.example", "reason": "NO_DNS"}]),

    # plain-dark.example: single port, dark - the control case.
    _state_row("plain-dark.example", 443, "NO_DNS", "NO_DNS", "UNREACHABLE",
               dark_hosts=[{"host": "plain-dark.example", "reason": "NO_DNS"}]),
]

VERDICTS = [
    _verdict_row("hidden-verdict.example", 8085, "ALIVE_NOT_MCP", "INCONCLUSIVE", False, True),
    _verdict_row("dual-verdict.example", 80, "ALIVE_NOT_MCP", "REGISTERED", True, False),
    _verdict_row("dual-verdict.example", 443, "ALIVE_MCP", "UNREGISTERED", False, False),
    _verdict_row("plain-dark.example", 443, "NO_DNS", "REGISTERED", True, False),
]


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
