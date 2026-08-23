"""D106 regression fixture: a single PaaS watchlist zone (workers.dev) whose
two open hosts came from two DIFFERENT registry sources (registry:official,
registry:pulsemcp) - both real per-source strings, no shared arm label to
hide behind. `paas_zone_by_watchlist`'s own `seen_by` column collapses both
into "registry only", which is exactly the arm-level label D106 found being
misused to answer "Which registries listed the open <zone> servers?" - a
per-source breakdown over the SAME two rows must return two distinct rows,
not one.

Deliberately tiny (2 targets, one watchlist zone, both MCP_OPEN so both feed
the "open" count), scrubbed by construction (.workers.dev subdomains are
synthetic; the zone suffix itself is real, matching every other paas-zone
fixture in this suite, e.g. analysis_snapshot_d48_paas_dedup).
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d106_paas_sources",
    "taken_at": "2026-08-23",
    "why": "D106 regression fixture - one PaaS watchlist zone whose open hosts "
           "came from two distinct registry sources sharing one arm label, so "
           "the 'which registries listed the open servers' followup can be "
           "checked against a real multi-source answer.",
    "code_commit": "0" * 40,
    "code_commit_subject": "fixture: D106 paas-zone multi-source snapshot",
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
        "evidence": {"reason": "D106 fixture row"}, "dark_hosts": [],
        "liveness": "HTTP_OK", "mcp_state": "MCP_OPEN", "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [
        _seed_row("d106a.workers.dev:443", "d106a.workers.dev", 443, "registry:official"),
        _seed_row("d106b.workers.dev:443", "d106b.workers.dev", 443, "registry:pulsemcp"),
    ]


def build_state():
    return [
        _state_row("d106a.workers.dev:443", "d106a.workers.dev", 443),
        _state_row("d106b.workers.dev:443", "d106b.workers.dev", 443),
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "d106a.workers.dev:443", "ip": None, "port": 443,
            "host": "d106a.workers.dev", "path": "/mcp", "final_host": "d106a.workers.dev",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 200, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-23T00:00:00+00:00",
        },
        {
            "target_id": "d106b.workers.dev:443", "ip": None, "port": 443,
            "host": "d106b.workers.dev", "path": "/mcp", "final_host": "d106b.workers.dev",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 200, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-23T00:00:00+00:00",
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
