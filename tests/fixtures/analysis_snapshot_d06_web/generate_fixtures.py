"""Generator for D06's synthetic "censys_web" arm snapshot - paired with
../analysis_snapshot_d06_registry (see that file's docstring for why two
directories are needed to exercise the multi-arm "Seen by" label).

Six targets:
  azure2.azurecontainerapps.io - MCP_AUTH_PROTECTED, same zone as the
      registry arm's azure1 - together they make azurecontainerapps.io a
      "censys_web + registry" zone in the watchlist card.
  multisrc-notmcp.example.net - NOT_MCP_UNVERIFIED with TWO sources of
      DIFFERENT evidence tiers (low and high) in one seed row - the
      "deliberately multi-source fixture target counted ONCE [at its
      highest tier]" acceptance criterion.
  notmcp-medium.example.net - NOT_MCP_UNVERIFIED with a single "medium:"
      source.
  dark-wide.example.io - DEAD_A_RECORD (dark under the WIDE definition
      only - narrow excludes it).
  dyndns1.example.duckdns.org - DYNAMIC_DNS domain_class bucket.
  rdns1.ec2-1-2-3-4.compute.amazonaws.com - PROVIDER_RDNS domain_class
      bucket.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d06_web",
    "taken_at": "2026-08-12",
    "why": "Synthetic fixture for D06's ported-derivations tests - the "
           "censys_web-arm half of the pair with analysis_snapshot_d06_registry. "
           "Scrubbed by construction (.example.net/.io hostnames plus vendored "
           "real PaaS/dynamic-dns/provider-rdns suffixes).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D06 derivations censys_web-arm synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["censys_web"], "targets": 6,
        "source_counts": {"censys_web": 6},
    },
}


def _seed_row(target_id, authority, port, sources):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [],
        "sources": sources, "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, liveness, mcp_state):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status,
        "evidence": {"reason": "D06 fixture row"}, "dark_hosts": [],
        "liveness": liveness, "mcp_state": mcp_state, "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def _src(evidence):
    return {"source": "censys_web", "observed_at": None, "evidence": evidence, "query": None}


_SIMPLE_ROWS = [
    # (authority, port, evidence, resolution_status, liveness, mcp_state)
    ("azure2.azurecontainerapps.io", 443, "censys web property", "ALIVE_MCP", "HTTP_OK", "MCP_AUTH_PROTECTED"),
    ("notmcp-medium.example.net", 443, "medium: banner session-id leak", "ALIVE_NOT_MCP", "HTTP_OK", "NOT_MCP_UNVERIFIED"),
    ("dark-wide.example.io", 443, "censys web property", "DEAD_A_RECORD", "DEAD_A_RECORD", "UNREACHABLE"),
    ("dyndns1.example.duckdns.org", 443, "censys web property", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    ("rdns1.ec2-1-2-3-4.compute.amazonaws.com", 443, "censys web property", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
]

# Two sources, "low" and "high" tier, on the SAME row - must count once at
# its highest tier (high), never twice.
_MULTISOURCE = ("multisrc-notmcp.example.net", 443,
                [_src("low: modelcontextprotocol in response body"),
                 _src("high: censys typed endpoint_type=MCP")],
                "ALIVE_NOT_MCP", "HTTP_OK", "NOT_MCP_UNVERIFIED")


def build_seed():
    rows = [
        _seed_row(f"{authority}:{port}", authority, port, [_src(evidence)])
        for authority, port, evidence, *_ in _SIMPLE_ROWS
    ]
    authority, port, sources, *_ = _MULTISOURCE
    rows.append(_seed_row(f"{authority}:{port}", authority, port, sources))
    return rows


def build_state():
    rows = [
        _state_row(f"{authority}:{port}", authority, port, resolution_status, liveness, mcp_state)
        for authority, port, _, resolution_status, liveness, mcp_state in _SIMPLE_ROWS
    ]
    authority, port, _, resolution_status, liveness, mcp_state = _MULTISOURCE
    rows.append(_state_row(f"{authority}:{port}", authority, port, resolution_status, liveness, mcp_state))
    return rows


def build_verdicts():
    return []


def build_captures():
    return []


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
