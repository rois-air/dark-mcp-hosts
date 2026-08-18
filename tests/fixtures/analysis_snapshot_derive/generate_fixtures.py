"""Generator for D04's synthetic snapshot fixture - exercises the
mcp_confidence / access two-axis mapping and the last_seen_live /
last_seen_source / last_seen_live_reason derivation, distinct from the D01-D03
fixtures which weren't built to cover this combination.

Five targets:
  authproc.example  - MCP_AUTH_PROTECTED, HTTP_OK, a capture -> CONFIRMED / AUTH_GATED,
                       last_seen_live from the probe.
  unconfirmed.example - MCP_OPEN_UNCONFIRMED, HTTP_OK, a capture -> PROBABLE / OPEN.
  notmcp.example     - NOT_MCP_UNVERIFIED, HTTP_OK (live but not MCP), a capture whose
                       observed_at DIFFERS from the seed source's observed_at, so a test
                       can tell "from the probe" apart from "from the seed" - this is the
                       requirement's explicit "live-but-not-MCP row" case.
  stale.example      - MCP_PRESENT_UNREACHED, TLS_ONLY (never reached HTTP), sourced only
                       from censys_web (observed_at null by construction) -> INDICATED /
                       UNREACHED, last_seen_live NULL, reason SOURCE_HAS_NO_TIMESTAMP.
  listed.example     - NOT_MCP_UNVERIFIED, NO_DNS (never probed), sourced only from the
                       registry (observed_at null - a listing, not a sighting) -> NONE /
                       NULL access, reason SOURCE_IS_A_LISTING.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_derive",
    "taken_at": "2026-08-11",
    "why": "Synthetic fixture for D04's derived-column tests (mcp_confidence / "
           "access / last_seen_live) - scrubbed by construction (.example hostnames).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D04 derived-columns synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan", "censys_web", "registry:official"], "targets": 5,
        "source_counts": {"shodan": 3, "censys_web": 1, "registry:official": 1},
    },
}

_SHODAN_SOURCE = {
    "source": "shodan", "observed_at": "2026-07-15T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}
_CENSYS_WEB_SOURCE = {
    "source": "censys_web", "observed_at": None,
    "evidence": "low: modelcontextprotocol in response body", "query": None,
}
_REGISTRY_SOURCE = {
    "source": "registry:official", "observed_at": None,
    "evidence": "registry survey: official", "query": None,
}


def _seed_row(target_id, authority, port, connect_ips, sources):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": connect_ips, "paths": [], "aliases": [],
        "sources": sources, "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, liveness, mcp_state):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "D04 fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def build_seed():
    return [
        _seed_row("authproc.example:443", "authproc.example", 443, ["203.0.113.11"],
                  [_SHODAN_SOURCE]),
        _seed_row("unconfirmed.example:443", "unconfirmed.example", 443, ["203.0.113.12"],
                  [_SHODAN_SOURCE]),
        _seed_row("notmcp.example:443", "notmcp.example", 443, ["203.0.113.13"],
                  [_SHODAN_SOURCE]),
        _seed_row("stale.example:443", "stale.example", 443, [], [_CENSYS_WEB_SOURCE]),
        _seed_row("listed.example:443", "listed.example", 443, [], [_REGISTRY_SOURCE]),
    ]


def build_state():
    return [
        _state_row("authproc.example:443", "authproc.example", 443, "ALIVE_MCP",
                   "HTTP_OK", "MCP_AUTH_PROTECTED"),
        _state_row("unconfirmed.example:443", "unconfirmed.example", 443, "ALIVE_MCP",
                   "HTTP_OK", "MCP_OPEN_UNCONFIRMED"),
        _state_row("notmcp.example:443", "notmcp.example", 443, "ALIVE_NOT_MCP",
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("stale.example:443", "stale.example", 443, "INCONCLUSIVE",
                   "TLS_ONLY", "MCP_PRESENT_UNREACHED"),
        _state_row("listed.example:443", "listed.example", 443, "NO_DNS",
                   "NO_DNS", "NOT_MCP_UNVERIFIED"),
    ]


def build_verdicts():
    return []


def build_captures():
    common = {
        "path": "/mcp", "method": "MODERN", "layer_reached": "http",
        "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
        "error": None, "cert_valid": True,
    }
    rows = []

    row = dict(common)
    row.update(target_id="authproc.example:443", ip="203.0.113.11", port=443,
               host="authproc.example", final_host="authproc.example", final_path="/mcp",
               http_status=401,
               headers={"www-authenticate": 'Bearer resource_metadata="https://authproc.example/.well-known/oauth-protected-resource"'},
               body_snippet="", tier=None, observed_at="2026-08-11T09:00:00+00:00")
    rows.append(row)

    row = dict(common)
    row.update(target_id="unconfirmed.example:443", ip="203.0.113.12", port=443,
               host="unconfirmed.example", final_host="unconfirmed.example", final_path="/mcp",
               http_status=200, headers={"mcp-session-id": "xyz"}, body_snippet="",
               tier=None, observed_at="2026-08-11T09:05:00+00:00")
    rows.append(row)

    # notmcp.example: the capture's observed_at (09:10) deliberately differs from
    # the seed source's observed_at (2026-07-15) so a test can tell "from the
    # probe" apart from "from the seed".
    row = dict(common)
    row.update(target_id="notmcp.example:443", ip="203.0.113.13", port=443,
               host="notmcp.example", final_host="notmcp.example", final_path="/mcp",
               http_status=404, headers={"content-type": "text/html"},
               body_snippet="<h1>Not Found</h1>", tier=None,
               observed_at="2026-08-11T09:10:00+00:00")
    rows.append(row)

    # stale.example and listed.example are never reached by the probe (TLS_ONLY /
    # NO_DNS) - no HTTP capture rows for them at all.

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
