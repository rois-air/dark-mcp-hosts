"""Generator for D50's committed synthetic snapshot fixture - offline, run
by hand (mirrors analysis_snapshot_d48_paas_dedup/generate_fixtures.py's own
precedent).

D50 found the residue caveat (funnel.py) asserting a single literal ("six
paths probed") as "a fixed engineering fact about the pipeline, never a
census measurement that could drift", when the real cohort measured 116/135
at six, 14 fewer, 5 more. This fixture reproduces that SHAPE at small scale:
five 'high' evidence-tier NOT_MCP_UNVERIFIED targets, each with a different
number of DISTINCT paths recorded in `captures` for its own (target_id,
snapshot) -

  resid-a/b/c.example -> 6 distinct paths each (the mode)
  resid-d.example     -> 2 distinct paths       (fewer than the mode)
  resid-e.example     -> 9 distinct paths        (more than the mode)

so `derivations.residue_path_count_distribution` has more than one bucket
to report and the rendered caveat's "N had fewer / M had more" clauses are
exercised on real (if synthetic) rows, not vacuously empty.

Single arm ('shodan') - not meant to exercise anything about arms. No
SHA256SUMS file: absence renders as `not_verifiable`, never an error
(analysis/load.py).
"""
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d50_residue_paths",
    "taken_at": "2026-08-22",
    "why": "Synthetic fixture for D50 - five high-evidence-tier "
           "NOT_MCP_UNVERIFIED targets with varying distinct-path counts "
           "recorded in captures, so the residue caveat's claim is measured "
           "from data instead of asserted as a fixed literal.",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D50 residue path-count distribution",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["censys"],
        "targets": 5,
        "source_counts": {"censys": 5},
    },
}

_SOURCE = {
    "source": "censys", "observed_at": "2026-08-05T00:00:00Z",
    "evidence": "high: censys typed endpoint_type=MCP",
    "query": "endpoint_type=MCP",
}

# (host, distinct path count)
_TARGETS = [
    ("resid-a.example", 6),
    ("resid-b.example", 6),
    ("resid-c.example", 6),
    ("resid-d.example", 2),
    ("resid-e.example", 9),
]

SEED = [
    {
        "target_id": f"{host}:443", "authority": host, "port": 443, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {}, "ssl": None,
    }
    for host, _n_paths in _TARGETS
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


STATE = [_state(host) for host, _n_paths in _TARGETS]

VERDICTS = []

_CAPTURE_DEFAULTS = {
    "ip": "203.0.113.50", "final_host": None, "method": "MODERN",
    "layer_reached": "http", "http_status": 404, "tier": "high",
    "error": None, "cert_valid": True,
    "dns": {"status": "OK", "cname_chain": []},
    "headers": {"content-type": "application/json"}, "body_snippet": "",
}


def _capture(host, path_index):
    path = f"/probed-path-{path_index}"
    return {
        "target_id": f"{host}:443", "host": host, "port": 443,
        "path": path, "final_path": path,
        "observed_at": "2026-08-05T00:00:00+00:00",
        **_CAPTURE_DEFAULTS,
    }


CAPTURES = [
    _capture(host, i)
    for host, n_paths in _TARGETS
    for i in range(n_paths)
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
    with open(os.path.join(HERE, "02_captures.jsonl"), "w") as f:
        for row in CAPTURES:
            f.write(json.dumps(row, sort_keys=True))
            f.write("\n")


if __name__ == "__main__":
    main()
