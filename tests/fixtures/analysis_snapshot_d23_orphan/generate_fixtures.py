"""Generator for a THIRD synthetic snapshot fixture, for D23: the real
census has 19 `state` rows across three runs with no matching `seed` row
(a redirect's final host/path, discovered mid-probe, that the seed export
never listed - see DASHBOARD.md/prd.json D23). This fixture reproduces that
shape at a testable scale: 2 ordinary targets plus 1 seed-less `state` row,
so a test can assert the seed-less count is named in the rendered output
rather than silently absorbed or silently dropped.

Deterministic, no randomness. Scrubbed by construction (.example hostnames).
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d23_orphan",
    "taken_at": "2026-08-18",
    "why": "D23 fixture: a `state` row with no matching `seed` row, exactly "
           "the real census's redirect-discovered-final shape - scrubbed by "
           "construction (.example hostnames).",
    "code_commit": "d23d23d23d23d23d23d23d23d23d23d23d23d23d",
    "code_commit_subject": "fixture: D23 seed-less state row",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan:d23"], "targets": 2,
        "source_counts": {"shodan:d23": 2},
    },
}

_SOURCE = {"source": "shodan:d23", "observed_at": None, "evidence": "fixture", "query": None}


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
        "evidence": {"reason": "d23 fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [
        _seed_row("d23a.example:443", "d23a.example", 443),
        _seed_row("d23b.example:443", "d23b.example", 443),
    ]


def build_state():
    return [
        _state_row("d23a.example:443", "d23a.example", 443, "ALIVE_MCP", "MCP_OPEN", "HTTP_OK"),
        _state_row("d23b.example:443", "d23b.example", 443, "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED", "HTTP_OK"),
        # No matching seed row: a redirect's final host, discovered mid-probe.
        _state_row(
            "d23-redirect-final.example:443", "d23-redirect-final.example", 443,
            "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED", "HTTP_OK",
        ),
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "d23a.example:443", "ip": None, "port": 443,
            "host": "d23a.example", "path": "/mcp", "final_host": "d23a.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 406, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-18T00:00:00+00:00",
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
