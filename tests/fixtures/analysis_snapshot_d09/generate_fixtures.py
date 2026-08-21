"""Generator for D09's committed synthetic snapshot fixture - offline, run by
hand (mirrors analysis_snapshot/generate_fixtures.py's own precedent).

Built to exercise every shape the Targets screen (D09) filters/renders on:
a multi-port host (host-grain port_count + strongest-state rollup), a live
host never sent to stage 4 (takeover = 'never checked'), a dark host judged
takeoverable and one judged not takeoverable (takeover = 'takeoverable' /
'judged, not takeoverable'), a DEAD_A_RECORD review row with NO provenance
(takeoverable=false but provenance ABSENT, distinguishing it from the
never-checked case), a censys_web-sourced row and a registry-sourced row each
with no capture at all (last_seen_live NULL, both reason codes), and one
IP-literal target (kind='ip', takeover = 'n/a - kind=ip' regardless of any
verdict).

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d09",
    "taken_at": "2026-08-18",
    "why": "Synthetic fixture for the Targets screen (D09) - scrubbed by "
           "construction (.example hostnames, TEST-NET-3 addresses).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D09 targets screen synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan", "censys", "censys_web", "registry"],
        "targets": 9,
        "source_counts": {"shodan": 5, "censys": 1, "censys_web": 1, "registry": 1, "ip": 1},
    },
}

_SHODAN_SOURCE = {
    "source": "shodan", "observed_at": "2026-08-01T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}
_CENSYS_WEB_SOURCE = {
    "source": "censys_web", "observed_at": None,
    "evidence": "low: modelcontextprotocol in response body", "query": "censys web aggregate",
}
_REGISTRY_SOURCE = {
    "source": "registry:official", "observed_at": None,
    "evidence": "registry survey: official", "query": "registry crawl",
}


def _seed_row(target_id, authority, port, kind, connect_ips, sources, meta=None):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": kind,
        "connect_ips": connect_ips, "paths": [], "aliases": [],
        "sources": sources, "meta": meta or {}, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, liveness, mcp_state,
                dark_hosts=None, protocol_version=None):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "fixture"}, "dark_hosts": dark_hosts or [],
        "liveness": liveness, "mcp_state": mcp_state,
        "framework": None, "cors_scope": None,
        "oauth_resource_metadata": None, "oauth_implied_host": None,
        "oauth_implied_path": None, "modern_supported_versions": None,
        "protocol_version": protocol_version, "protocol_version_source": None,
        "protocol_version_offered": "2025-11-25",
    }


def _verdict_row(target_id, host, resolution_status, rdap_status, judged_host,
                  takeoverable, method, platform, confidence, review,
                  provenance, checked_at):
    return {
        "target_id": target_id, "host": host, "resolution_status": resolution_status,
        "rdap_status": rdap_status, "judged_host": judged_host,
        "provenance": provenance, "checked_at": checked_at,
        "verdict": {
            "takeoverable": takeoverable, "method": method, "platform": platform,
            "confidence": confidence, "review": review,
        },
    }


def _capture(target_id, ip, port, host, http_status, tier, observed_at, path="/mcp"):
    return {
        "target_id": target_id, "ip": ip, "port": port, "host": host, "path": path,
        "final_host": host, "final_path": path, "method": "MODERN",
        "layer_reached": "http",
        "dns": {"status": "OK", "a": [ip] if ip else [], "aaaa": [], "cname_chain": []},
        "http_status": http_status, "tier": tier, "error": None, "cert_valid": True,
        "observed_at": observed_at,
        "headers": {"content-type": "application/json"},
        "body_snippet": '{"jsonrpc":"2.0","result":{}}' if tier == "high" else "",
    }


def build_seed():
    return [
        _seed_row("multi.example:443", "multi.example", 443, "name",
                  ["203.0.113.10"], [_SHODAN_SOURCE]),
        _seed_row("multi.example:8080", "multi.example", 8080, "name",
                  ["203.0.113.10"], [_SHODAN_SOURCE]),
        _seed_row("gated.example:443", "gated.example", 443, "name",
                  ["203.0.113.11"], [_SHODAN_SOURCE]),
        _seed_row("stale.example:443", "stale.example", 443, "name",
                  [], [_CENSYS_WEB_SOURCE]),
        _seed_row("listed.example:443", "listed.example", 443, "name",
                  [], [_REGISTRY_SOURCE]),
        _seed_row("dark1.example:443", "dark1.example", 443, "name",
                  [], [_SHODAN_SOURCE]),
        _seed_row("dark2.example:443", "dark2.example", 443, "name",
                  [], [_SHODAN_SOURCE]),
        _seed_row("dead1.example:443", "dead1.example", 443, "name",
                  ["203.0.113.12"], [_SHODAN_SOURCE]),
        _seed_row("203.0.113.9:443", "203.0.113.9", 443, "ip",
                  ["203.0.113.9"], [{"source": "censys", "observed_at": "2026-08-02T00:00:00Z",
                                     "evidence": "high: censys_mcp_endpoint", "query": "ip scan"}]),
    ]


def build_state():
    return [
        _state_row("multi.example:443", "multi.example", 443, "ALIVE_MCP",
                   "HTTP_OK", "MCP_OPEN", protocol_version="2025-11-25"),
        _state_row("multi.example:8080", "multi.example", 8080, "ALIVE_NOT_MCP",
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("gated.example:443", "gated.example", 443, "ALIVE_MCP",
                   "HTTP_OK", "MCP_AUTH_PROTECTED"),
        _state_row("stale.example:443", "stale.example", 443, "ALIVE_NOT_MCP",
                   "TLS_ONLY", "MCP_PRESENT_UNREACHED"),
        _state_row("listed.example:443", "listed.example", 443, "ALIVE_NOT_MCP",
                   "UNREACHABLE", "NOT_MCP_UNVERIFIED"),
        _state_row("dark1.example:443", "dark1.example", 443, "NO_DNS",
                   "NO_DNS", "UNREACHABLE",
                   dark_hosts=[{"host": "dark1.example", "reason": "NO_DNS"}]),
        _state_row("dark2.example:443", "dark2.example", 443, "DANGLING_CNAME",
                   "NO_DNS", "UNREACHABLE",
                   dark_hosts=[{"host": "dark2.example", "reason": "DANGLING_CNAME"}]),
        _state_row("dead1.example:443", "dead1.example", 443, "DEAD_A_RECORD",
                   "DEAD_A_RECORD", "UNREACHABLE"),
        _state_row("203.0.113.9:443", "203.0.113.9", 443, "ALIVE_MCP",
                   "HTTP_OK", "MCP_OPEN"),
    ]


def build_verdicts():
    return [
        _verdict_row("dark1.example:443", "dark1.example", "NO_DNS", "UNREGISTERED",
                     "dark1.example", True, "RDAP_UNREGISTERED", None, "high", False,
                     "PUBLISHED_LISTING", "2026-08-17T00:00:00Z"),
        _verdict_row("dark2.example:443", "dark2.example", "DANGLING_CNAME", "REGISTERED",
                     "dark2.example", False, "NONE", None, "low", False,
                     "CERT_OR_WEB_PROPERTY", "2026-08-17T01:00:00Z"),
        _verdict_row("dead1.example:443", None, "DEAD_A_RECORD", "INCONCLUSIVE", None,
                     False, "NONE", None, "low", True, None, "2026-08-17T02:00:00Z"),
    ]


def build_captures():
    return [
        _capture("multi.example:443", "203.0.113.10", 443, "multi.example",
                  406, "high", "2026-08-15T00:00:00+00:00"),
        _capture("multi.example:8080", "203.0.113.10", 8080, "multi.example",
                  404, None, "2026-08-15T00:05:00+00:00", path="/status"),
        _capture("gated.example:443", "203.0.113.11", 443, "gated.example",
                  401, None, "2026-08-16T00:00:00+00:00"),
        _capture("203.0.113.9:443", "203.0.113.9", 443, "203.0.113.9",
                  406, "high", "2026-08-14T00:00:00+00:00"),
        # dark1/dark2/dead1 never answered HTTP - a DNS-layer miss line each,
        # so they still appear in captures.jsonl (T03's "never drop a target
        # for lack of signal") but contribute no probe_at.
        {
            "target_id": "dark1.example:443", "ip": None, "port": 443,
            "host": "dark1.example", "path": None, "final_host": None,
            "final_path": None, "method": "GET", "layer_reached": "dns",
            "dns": {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []},
            "http_status": None, "tier": None, "error": None, "cert_valid": None,
            "observed_at": "2026-08-15T12:00:00+00:00", "headers": {}, "body_snippet": "",
        },
        {
            "target_id": "dark2.example:443", "ip": None, "port": 443,
            "host": "dark2.example", "path": None, "final_host": None,
            "final_path": None, "method": "GET", "layer_reached": "dns",
            "dns": {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": ["cdn.example"]},
            "http_status": None, "tier": None, "error": None, "cert_valid": None,
            "observed_at": "2026-08-15T12:05:00+00:00", "headers": {}, "body_snippet": "",
        },
        {
            "target_id": "dead1.example:443", "ip": "203.0.113.12", "port": 443,
            "host": "dead1.example", "path": "/mcp", "final_host": None,
            "final_path": None, "method": "GET", "layer_reached": "tcp",
            "dns": {"status": "OK", "a": ["203.0.113.12"], "aaaa": [], "cname_chain": []},
            "http_status": None, "tier": None, "error": "ConnectionRefusedError",
            "cert_valid": None, "observed_at": "2026-08-15T12:10:00+00:00",
            "headers": {}, "body_snippet": "",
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
