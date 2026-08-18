"""Generator for the FIRST of a pair of synthetic snapshots (this one and
analysis_snapshot_4/) built for D03's inventory-view tests - distinct from
analysis_snapshot/ and analysis_snapshot_2/, which D01/D02 already pin exact
row counts against.

The pair exercises the four inventory-view shapes those two fixtures don't:
a target ("shared.example:443") that is re-observed in the SECOND snapshot
with a stronger mcp_state and a different source, so the dedup/latest-wins
and sources-union rules have something to bite on; an IP-literal row
("198.51.100.7:443", kind="ip") with no hostname to normalise to; and a
multi-port host ("duo.example" on 80 and 443) with one strong and one weak
port, for the host-grain roll-up.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_3",
    "taken_at": "2026-08-01",
    "why": "First of a paired synthetic snapshot fixture for D03's inventory "
           "view tests - scrubbed by construction (.example hostnames, "
           "TEST-NET-3 addresses).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D03 inventory view synthetic snapshot (run 1)",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan"], "targets": 4,
        "source_counts": {"shodan": 4},
    },
}

_SHODAN_SOURCE = {
    "source": "shodan", "observed_at": "2026-07-25T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}


def _seed_row(target_id, authority, port, kind, connect_ips):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": kind,
        "connect_ips": connect_ips, "paths": [], "aliases": [],
        "sources": [_SHODAN_SOURCE], "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, evidence, liveness, mcp_state):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status, "evidence": evidence,
        "dark_hosts": [], "liveness": liveness, "mcp_state": mcp_state,
        "framework": None, "cors_scope": None,
        "oauth_resource_metadata": None, "oauth_implied_host": None,
        "oauth_implied_path": None, "modern_supported_versions": None,
        "protocol_version": None, "protocol_version_source": None,
        "protocol_version_offered": "2025-11-25",
    }


def build_seed():
    return [
        _seed_row("shared.example:443", "shared.example", 443, "name", ["203.0.113.80"]),
        _seed_row("duo.example:443", "duo.example", 443, "name", ["203.0.113.90"]),
        _seed_row("duo.example:80", "duo.example", 80, "name", ["203.0.113.90"]),
        _seed_row("198.51.100.7:443", "198.51.100.7", 443, "ip", ["198.51.100.7"]),
    ]


def build_state():
    return [
        _state_row("shared.example:443", "shared.example", 443, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier"}, "HTTP_OK",
                   "NOT_MCP_UNVERIFIED"),
        _state_row("duo.example:443", "duo.example", 443, "ALIVE_MCP",
                   {"reason": "high-tier MCP capture on /mcp"}, "HTTP_OK", "MCP_OPEN"),
        _state_row("duo.example:80", "duo.example", 80, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier"}, "HTTP_OK",
                   "NOT_MCP_UNVERIFIED"),
        _state_row("198.51.100.7:443", "198.51.100.7", 443, "ALIVE_MCP",
                   {"reason": "high-tier MCP capture on /mcp"}, "HTTP_OK", "MCP_OPEN"),
    ]


def build_verdicts():
    return []


def build_captures():
    common = {
        "path": "/mcp", "method": "MODERN", "layer_reached": "http",
        "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
        "error": None, "cert_valid": True, "observed_at": "2026-08-01T00:00:00+00:00",
        "headers": {"content-type": "text/html"}, "body_snippet": "<h1>ok</h1>",
        "tier": None,
    }
    rows = []

    row = dict(common)
    row.update(target_id="shared.example:443", ip="203.0.113.80", port=443,
               host="shared.example", final_host="shared.example", final_path="/mcp",
               http_status=404)
    rows.append(row)

    row = dict(common)
    row.update(target_id="duo.example:443", ip="203.0.113.90", port=443,
               host="duo.example", final_host="duo.example", final_path="/mcp",
               http_status=406,
               headers={"content-type": "application/json", "mcp-session-id": "abc"},
               body_snippet='{"jsonrpc":"2.0","result":{}}', tier="high")
    rows.append(row)

    row = dict(common)
    row.update(target_id="duo.example:80", ip="203.0.113.90", port=80,
               host="duo.example", final_host="duo.example", final_path="/mcp",
               http_status=404)
    rows.append(row)

    row = dict(common)
    row.update(target_id="198.51.100.7:443", ip="198.51.100.7", port=443,
               host="198.51.100.7", final_host="198.51.100.7", final_path="/mcp",
               http_status=406,
               headers={"content-type": "application/json", "mcp-session-id": "xyz"},
               body_snippet='{"jsonrpc":"2.0","result":{}}', tier="high")
    rows.append(row)

    return rows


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
