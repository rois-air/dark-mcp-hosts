"""Generator for D06's synthetic "registry" arm snapshot - paired with
../analysis_snapshot_d06_web (the "censys_web" arm) so the D06 derivation
tests have two DISTINCT arms to exercise the PAAS_TENANT-by-zone "Seen by"
label (`arm` is a snapshot-wide property, derived once from MANIFEST.seed -
never a per-row field - so testing "registry only" vs "web + registry"
requires two snapshot directories, not two rows in one).

Seven targets:
  open1.workers.dev / gated1.workers.dev - MCP_OPEN / MCP_AUTH_PROTECTED in
      the workers.dev zone watchlist entry, registry-only.
  azure1.azurecontainerapps.io - MCP_OPEN in a zone ALSO seeded by the web
      arm's azure2 (see the sibling fixture) - "seen by" becomes multi-arm.
  notmcp-low.example.com - NOT_MCP_UNVERIFIED with a single "low:"-tiered
      source, for the evidence-tier-by-highest-tier-per-target derivation.
  dark-narrow.example.com - NO_DNS (the narrow dark definition).
  203.0.113.77:443 - kind=ip, for the IP_LITERAL domain_class bucket.
  custom1.example.org - MCP_OPEN with no matching suffix - CUSTOM_DOMAIN.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_d06_registry",
    "taken_at": "2026-08-12",
    "why": "Synthetic fixture for D06's ported-derivations tests (evidence "
           "tier, domain shape, PAAS zone watchlist, dark definitions) - "
           "scrubbed by construction (.example/.org hostnames plus vendored "
           "real PaaS zone suffixes).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: D06 derivations registry-arm synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["registry:official"], "targets": 7,
        "source_counts": {"registry:official": 7},
    },
}


def _source(evidence):
    return {"source": "registry:official", "observed_at": None,
            "evidence": evidence, "query": None}


def _seed_row(target_id, authority, port, kind, evidence):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": kind,
        "connect_ips": [], "paths": [], "aliases": [],
        "sources": [_source(evidence)], "meta": {}, "ssl": None,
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


_ROWS = [
    # (authority, port, kind, evidence, resolution_status, liveness, mcp_state)
    ("open1.workers.dev", 443, "name", "registry survey: official", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    ("gated1.workers.dev", 443, "name", "registry survey: official", "ALIVE_MCP", "HTTP_OK", "MCP_AUTH_PROTECTED"),
    ("azure1.azurecontainerapps.io", 443, "name", "registry survey: official", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    ("notmcp-low.example.com", 443, "name", "low: modelcontextprotocol in response body", "ALIVE_NOT_MCP", "HTTP_OK", "NOT_MCP_UNVERIFIED"),
    ("dark-narrow.example.com", 443, "name", "registry survey: official", "NO_DNS", "NO_DNS", "UNREACHABLE"),
    ("203.0.113.77", 443, "ip", "registry survey: official", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
    ("custom1.example.org", 443, "name", "registry survey: official", "ALIVE_MCP", "HTTP_OK", "MCP_OPEN"),
]


def build_seed():
    return [
        _seed_row(f"{authority}:{port}", authority, port, kind, evidence)
        for authority, port, kind, evidence, *_ in _ROWS
    ]


def build_state():
    return [
        _state_row(f"{authority}:{port}", authority, port, resolution_status, liveness, mcp_state)
        for authority, port, _, _, resolution_status, liveness, mcp_state in _ROWS
    ]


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
