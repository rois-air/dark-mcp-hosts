"""Second D40 fixture snapshot: repeats the SAME corrupted seed-less
target_id ("fixturehost.examplemcp:443") from analysis_snapshot_d40_corrupt
in a different run, exactly the real census's shape (e.g.
"aipro.int.gdcorp.tools:443" is seed-less in three separate snapshots) -
one distinct (host,port) pair counted once per run that saw it. Loading
both D40 fixtures together gives total=3 seed-less `state` rows over
distinct_count=2 (host,port) pairs, so a test can assert the two figures
are reconciled rather than only exercising the case where they coincide.

Deterministic, no randomness. Scrubbed by construction (.example hostnames).
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d40_corrupt_2",
    "taken_at": "2026-08-22",
    "why": "D40 fixture: the same corrupted seed-less target_id reappearing "
           "in a second run - total (per-observation) and distinct "
           "(host,port) diverge, exactly like the real census's 19 vs 16.",
    "code_commit": "d40d40d40d40d40d40d40d40d40d40d40d40d40e",
    "code_commit_subject": "fixture: D40 seed-less row repeated in a second run",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan:d40"], "targets": 1,
        "source_counts": {"shodan:d40": 1},
    },
}

_SOURCE = {"source": "shodan:d40", "observed_at": None, "evidence": "fixture", "query": None}


def _seed_row(target_id, authority, port):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_SOURCE],
        "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, mcp_state, liveness):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "d40 fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [_seed_row("d40c.example:443", "d40c.example", 443)]


def build_state():
    return [
        _state_row("d40c.example:443", "d40c.example", 443, "ALIVE_MCP", "MCP_OPEN", "HTTP_OK"),
        # Same corrupted target_id as analysis_snapshot_d40_corrupt, seen
        # again in this run - no matching seed row here either.
        _state_row(
            "fixturehost.examplemcp:443", "fixturehost.examplemcp", 443,
            "NO_DNS", "NOT_MCP_UNVERIFIED", "NO_DNS",
        ),
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "d40c.example:443", "ip": None, "port": 443,
            "host": "d40c.example", "path": "/mcp", "final_host": "d40c.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 406, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-22T00:00:00+00:00",
        },
    ]


def _write_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")


def _write_jsonl(path, rows):
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def write_snapshot_dir(directory):
    os.makedirs(directory, exist_ok=True)
    _write_json(os.path.join(directory, "MANIFEST.json"), MANIFEST)
    _write_json(os.path.join(directory, "01_seed.json"), build_seed())
    _write_json(os.path.join(directory, "03_state.json"), build_state())
    _write_json(os.path.join(directory, "04_verdicts.json"), build_verdicts())
    _write_jsonl(os.path.join(directory, "02_captures.jsonl"), build_captures())

    files = ["MANIFEST.json", "01_seed.json", "03_state.json", "04_verdicts.json",
              "02_captures.jsonl"]
    sums_path = os.path.join(directory, "SHA256SUMS")
    with open(sums_path, "w") as f:
        for name in files:
            digest = _sha256(os.path.join(directory, name))
            f.write(f"{digest}  {name}\n")


if __name__ == "__main__":
    write_snapshot_dir(HERE)
    print(f"wrote {HERE}")
