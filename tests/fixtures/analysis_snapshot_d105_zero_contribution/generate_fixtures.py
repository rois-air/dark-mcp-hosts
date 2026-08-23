"""D105 (reopened) regression fixture: a registry-arm snapshot with THREE
real sources, only two of which land any target in the top state
(MCP_OPEN). registry:smithery seeds one target but that target's own
`mcp_state` is NOT_MCP_UNVERIFIED - exactly the real census's
registry:smithery, which seeded 233 targets with zero among them
MCP_OPEN. A plain GROUP BY over MCP_OPEN hits drops this source's row
outright, leaving the source followup's "3 sources" question answered by a
query that returns only 2 - this fixture pins the fix (a LEFT JOIN that
keeps the zero-contribution source, reporting 0).

Deliberately tiny (3 targets), scrubbed by construction (.example
hostnames), no randomness.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d105_zero_contribution",
    "taken_at": "2026-08-21",
    "why": "D105 reopened regression fixture - a third real source seeds a "
           "target but contributes none to the top state, so a plain GROUP "
           "BY over that state drops its row instead of reporting 0.",
    "code_commit": "0" * 40,
    "code_commit_subject": "fixture: D105 zero-contribution-source snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["registry:official", "registry:pulsemcp", "registry:smithery"],
        "targets": 3,
        "source_counts": {
            "registry:official": 1, "registry:pulsemcp": 1, "registry:smithery": 1,
        },
    },
}


def _seed_row(target_id, authority, port, source):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [],
        "sources": [{
            "source": source, "observed_at": None,
            "evidence": f"registry survey: {source.split(':', 1)[1]}", "query": None,
        }],
        "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port, mcp_state, resolution_status, liveness):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "D105 zero-contribution fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [
        _seed_row("d105c-open1.example:443", "d105c-open1.example", 443, "registry:official"),
        _seed_row("d105c-open2.example:443", "d105c-open2.example", 443, "registry:pulsemcp"),
        _seed_row("d105c-zero.example:443", "d105c-zero.example", 443, "registry:smithery"),
    ]


def build_state():
    return [
        _state_row("d105c-open1.example:443", "d105c-open1.example", 443,
                    "MCP_OPEN", "ALIVE_MCP", "HTTP_OK"),
        _state_row("d105c-open2.example:443", "d105c-open2.example", 443,
                    "MCP_OPEN", "ALIVE_MCP", "HTTP_OK"),
        _state_row("d105c-zero.example:443", "d105c-zero.example", 443,
                    "NOT_MCP_UNVERIFIED", "ALIVE_NOT_MCP", "HTTP_OK"),
    ]


def build_verdicts():
    return []


def _capture(target_id, host, http_status, headers, body, tier):
    return {
        "target_id": target_id, "ip": None, "port": 443,
        "host": host, "path": "/mcp", "final_host": host,
        "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
        "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
        "http_status": http_status, "headers": headers,
        "body_snippet": body, "tier": tier,
        "error": None, "cert_valid": True, "observed_at": "2026-08-21T00:00:00+00:00",
    }


def build_captures():
    return [
        _capture("d105c-open1.example:443", "d105c-open1.example", 200,
                  {"mcp-session-id": "xyz"}, '{"jsonrpc":"2.0","result":{}}', "high"),
        _capture("d105c-open2.example:443", "d105c-open2.example", 200,
                  {"mcp-session-id": "xyz"}, '{"jsonrpc":"2.0","result":{}}', "high"),
        _capture("d105c-zero.example:443", "d105c-zero.example", 200, {}, "<html></html>", "none"),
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
