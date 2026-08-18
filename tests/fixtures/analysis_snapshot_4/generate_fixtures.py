"""Generator for the SECOND of a pair of synthetic snapshots (analysis_snapshot_3/
and this one) built for D03's inventory-view tests.

Re-observes "shared.example:443" from analysis_snapshot_3/ nine days later,
with a stronger mcp_state (MCP_OPEN instead of NOT_MCP_UNVERIFIED) and a
DIFFERENT source (censys instead of shodan) - so the inventory view's
"latest observation wins, sources unioned across every run" rule has
something to prove: the winning row must carry this snapshot's state, but
`sources` must still contain analysis_snapshot_3's shodan entry too.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_4",
    "taken_at": "2026-08-10",
    "why": "Second of a paired synthetic snapshot fixture for D03's inventory "
           "view tests - scrubbed by construction (.example hostnames).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D03 inventory view synthetic snapshot (run 2)",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["censys"], "targets": 1,
        "source_counts": {"censys": 1},
    },
}

_CENSYS_SOURCE = {
    "source": "censys", "observed_at": "2026-08-10T00:00:00Z",
    "evidence": "low: modelcontextprotocol in response body",
    "query": "host.services.endpoints.http.body: \"modelcontextprotocol\"",
}


def build_seed():
    return [
        {
            "target_id": "shared.example:443", "authority": "shared.example",
            "port": 443, "kind": "name", "connect_ips": ["203.0.113.80"],
            "paths": [], "aliases": [], "sources": [_CENSYS_SOURCE], "meta": {},
            "ssl": None,
        },
    ]


def build_state():
    return [
        {
            "target_id": "shared.example:443", "host": "shared.example", "port": 443,
            "resolution_status": "ALIVE_MCP",
            "evidence": {"reason": "high-tier MCP capture on /mcp"},
            "dark_hosts": [], "liveness": "HTTP_OK", "mcp_state": "MCP_OPEN",
            "framework": None, "cors_scope": None, "oauth_resource_metadata": None,
            "oauth_implied_host": None, "oauth_implied_path": None,
            "modern_supported_versions": None, "protocol_version": None,
            "protocol_version_source": None, "protocol_version_offered": "2025-11-25",
        },
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "shared.example:443", "ip": "203.0.113.80", "port": 443,
            "host": "shared.example", "path": "/mcp", "final_host": "shared.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "http_status": 406, "tier": "high", "error": None, "cert_valid": True,
            "observed_at": "2026-08-10T00:00:00+00:00",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}',
            "headers": {"content-type": "application/json", "mcp-session-id": "def"},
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
