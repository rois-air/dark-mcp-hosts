"""Generator for a synthetic snapshot fixture, for RV07: the MIRROR IMAGE of
D40's seed-less state row (a `state` row with no matching `seed` row). Here
one seed row has no matching `state` row at all - a target this census
claimed to have seeded but never actually probed. 0 of these on every real
frozen snapshot today, so a positive test needs a fixture that manufactures
one: `rv07b.example` is seeded but carries no state/captures/verdicts row,
while `rv07a.example` is an ordinary seeded-and-probed target alongside it.

Deterministic, no randomness. Scrubbed by construction (.example hostnames).
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_rv07_unprobed",
    "taken_at": "2026-08-24",
    "why": "RV07 fixture: one seeded target with no matching state row at "
           "all (unprobed_seed's positive case) - scrubbed by construction "
           "(.example hostnames).",
    "code_commit": "1207120712071207120712071207120712071207",
    "code_commit_subject": "fixture: RV07 unprobed-seed row",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan:rv07"], "targets": 2,
        "source_counts": {"shodan:rv07": 2},
    },
}

_SOURCE = {"source": "shodan:rv07", "observed_at": None, "evidence": "fixture", "query": None}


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
        "evidence": {"reason": "rv07 fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [
        _seed_row("rv07a.example:443", "rv07a.example", 443),
        # No matching state row anywhere below - the unprobed case.
        _seed_row("rv07b.example:443", "rv07b.example", 443),
    ]


def build_state():
    return [
        _state_row("rv07a.example:443", "rv07a.example", 443, "ALIVE_MCP", "MCP_OPEN", "HTTP_OK"),
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "rv07a.example:443", "ip": None, "port": 443,
            "host": "rv07a.example", "path": "/mcp", "final_host": "rv07a.example",
            "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
            "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": 406, "headers": {"mcp-session-id": "xyz"},
            "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
            "error": None, "cert_valid": True, "observed_at": "2026-08-24T00:00:00+00:00",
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
