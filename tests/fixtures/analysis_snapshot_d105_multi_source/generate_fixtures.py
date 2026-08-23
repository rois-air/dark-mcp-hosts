"""D105 regression fixture: a registry-arm snapshot whose two real sources
(registry:official, registry:pulsemcp) SHARE one family prefix ('registry').
analysis_snapshot_2 (the D82 fixture) has only one real source, so it can't
tell a per-source breakdown apart from a per-family one - this one can: if
the drill card's source followup ever regresses to grouping by
`derive._FAMILY_EXPR` again, both targets collapse into a single 'registry'
row instead of the two the "2 sources" question promises.

Deliberately tiny (2 targets, both MCP_OPEN so both sources feed the top
state), scrubbed by construction (.example hostnames), no randomness.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d105_multi_source",
    "taken_at": "2026-08-20",
    "why": "D105 regression fixture - two real registry sources sharing one "
           "family prefix, so a per-family breakdown collapses them and a "
           "per-source one does not.",
    "code_commit": "0" * 40,
    "code_commit_subject": "fixture: D105 multi-source-one-family snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["registry:official", "registry:pulsemcp"], "targets": 2,
        "source_counts": {"registry:official": 1, "registry:pulsemcp": 1},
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


def _state_row(target_id, host, port):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": "ALIVE_MCP",
        "evidence": {"reason": "D105 fixture row"}, "dark_hosts": [],
        "liveness": "HTTP_OK", "mcp_state": "MCP_OPEN", "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [
        _seed_row("d105a.example:443", "d105a.example", 443, "registry:official"),
        _seed_row("d105b.example:443", "d105b.example", 443, "registry:pulsemcp"),
    ]


def build_state():
    return [
        _state_row("d105a.example:443", "d105a.example", 443),
        _state_row("d105b.example:443", "d105b.example", 443),
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "d105a.example:443", "ip": None, "port": 443,
            "host": "d105a.example", "path": "/mcp", "final_host": "d105a.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 200, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-20T00:00:00+00:00",
        },
        {
            "target_id": "d105b.example:443", "ip": None, "port": 443,
            "host": "d105b.example", "path": "/mcp", "final_host": "d105b.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 200, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-20T00:00:00+00:00",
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
