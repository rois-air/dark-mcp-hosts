"""Generator for a SECOND synthetic snapshot fixture, distinct from
analysis_snapshot/ - needed to test that census.sqlite holds more than one
snapshot at once and that reloading one never disturbs the other's rows.

Deliberately tiny (3 targets) and a different arm (`registry`) from
analysis_snapshot's `censys+shodan`, so a test can assert both snapshots'
arms are visible in the same database. Deterministic, no randomness.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_2",
    "taken_at": "2026-08-05",
    "why": "Second synthetic fixture for the D01 multi-snapshot loader tests - "
           "scrubbed by construction (.example hostnames).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: second analysis loader synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["registry:official"], "targets": 3,
        "source_counts": {"registry:official": 3},
    },
}

_REGISTRY_SOURCE = {
    "source": "registry:official", "observed_at": None,
    "evidence": "registry survey: official", "query": None,
}


def _seed_row(target_id, authority, port):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [], "sources": [_REGISTRY_SOURCE],
        "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, mcp_state, liveness):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "registry-arm fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def _verdict_row(target_id, host, resolution_status):
    return {
        "target_id": target_id, "host": host, "resolution_status": resolution_status,
        "rdap_status": "INCONCLUSIVE", "judged_host": None,
        "verdict": {
            "takeoverable": False, "method": "NONE", "platform": None,
            "confidence": "low", "review": True,
        },
    }


def build_seed():
    return [
        _seed_row("reg1.example:443", "reg1.example", 443),
        _seed_row("reg2.example:443", "reg2.example", 443),
        _seed_row("reg3.example:443", "reg3.example", 443),
    ]


def build_state():
    return [
        _state_row("reg1.example:443", "reg1.example", 443, "ALIVE_MCP", "MCP_OPEN", "HTTP_OK"),
        _state_row("reg2.example:443", "reg2.example", 443, "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED", "HTTP_OK"),
        _state_row("reg3.example:443", "reg3.example", 443, "NO_DNS", "UNREACHABLE", "NO_DNS"),
    ]


def build_verdicts():
    return [_verdict_row("reg3.example:443", "reg3.example", "NO_DNS")]


def build_captures():
    return [
        {
            "target_id": "reg1.example:443", "ip": None, "port": 443,
            "host": "reg1.example", "path": "/mcp", "final_host": "reg1.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 406, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-05T00:00:00+00:00",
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
