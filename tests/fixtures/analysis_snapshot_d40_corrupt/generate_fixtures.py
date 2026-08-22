"""Generator for a FOURTH synthetic snapshot fixture, for D40: the real
census's 19 seed-less `state` rows (D23) are not one uniform thing. 14 of
the 16 distinct ones are an upstream capture defect - a probed path word
glued onto a real hostname with no separator (e.g. "guutit.app" + "mcp" ->
"guutit.appmcp"), evidenced by every one resolving NXDOMAIN - and the
remaining 2 don't fit that shape at all. This fixture reproduces BOTH
shapes at a testable scale: 2 ordinary targets, 1 seed-less row that looks
like the glued-path corruption, and 1 seed-less row that doesn't, so a test
can assert the caveat splits them rather than asserting one cause for all
of them (the retracted "redirect's final host" story this fixes).

Deterministic, no randomness. Scrubbed by construction (.example hostnames).
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d40_corrupt",
    "taken_at": "2026-08-22",
    "why": "D40 fixture: seed-less `state` rows split between an upstream "
           "capture defect (glued host+path, NXDOMAIN) and an unexplained "
           "remainder - scrubbed by construction (.example hostnames).",
    "code_commit": "d40d40d40d40d40d40d40d40d40d40d40d40d40d",
    "code_commit_subject": "fixture: D40 seed-less state row split",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan:d40"], "targets": 2,
        "source_counts": {"shodan:d40": 2},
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
    return [
        _seed_row("d40a.example:443", "d40a.example", 443),
        _seed_row("d40b.example:443", "d40b.example", 443),
    ]


def build_state():
    return [
        _state_row("d40a.example:443", "d40a.example", 443, "ALIVE_MCP", "MCP_OPEN", "HTTP_OK"),
        _state_row("d40b.example:443", "d40b.example", 443, "ALIVE_NOT_MCP", "NOT_MCP_UNVERIFIED", "HTTP_OK"),
        # No matching seed row, and shaped like the real corruption: a
        # probed path word ("mcp") glued onto a real-looking hostname
        # ("fixturehost.example") with no separator.
        _state_row(
            "fixturehost.examplemcp:443", "fixturehost.examplemcp", 443,
            "NO_DNS", "NOT_MCP_UNVERIFIED", "NO_DNS",
        ),
        # No matching seed row, but does NOT match that shape - cause not
        # established.
        _state_row(
            "d40-unexplained.example:443", "d40-unexplained.example", 443,
            "NO_DNS", "NOT_MCP_UNVERIFIED", "NO_DNS",
        ),
    ]


def build_verdicts():
    return []


def build_captures():
    return [
        {
            "target_id": "d40a.example:443", "ip": None, "port": 443,
            "host": "d40a.example", "path": "/mcp", "final_host": "d40a.example",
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
