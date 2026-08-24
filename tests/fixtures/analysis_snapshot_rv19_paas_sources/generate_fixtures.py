"""RV19 fixture: a per-source PaaS-zone breakdown needs (1) a host listed by
TWO source families at once, to prove the overlap count and the "counted
under both" rule, and (2) a source family the code has never seen before
(`crtsh`), to prove a family gets its own column purely from the data, with
no hardcoded list anywhere in the code path.

Two watchlist zones (workers.dev, vercel.app), four hosts:
  - rv19a.workers.dev - registry only
  - rv19b.workers.dev - shodan AND censys (the two-source overlap case)
  - rv19c.vercel.app  - censys_web only
  - rv19d.vercel.app  - crtsh only (unseen family)

All four MCP_OPEN, so every host also counts toward "MCP present"/"Open" on
the existing arm-labelled card - this fixture exercises both cards over the
same rows. Hostnames are synthetic subdomains of real, already-used-in-tests
PaaS zone suffixes (workers.dev, vercel.app), matching every other paas-zone
fixture in this suite.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)

MANIFEST = {
    "snapshot": "analysis_snapshot_rv19_paas_sources",
    "taken_at": "2026-08-24",
    "why": "RV19 fixture - a per-source PaaS-zone breakdown: one host listed by "
           "two source families at once (the overlap case) and one host listed "
           "only by a source family the code has never seen before.",
    "code_commit": "0" * 40,
    "code_commit_subject": "fixture: RV19 paas-zone per-source snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["registry:acme", "shodan", "censys", "censys_web", "crtsh"],
        "targets": 4,
        "source_counts": {
            "registry:acme": 1, "shodan": 1, "censys": 1, "censys_web": 1, "crtsh": 1,
        },
    },
}


def _seed_row(target_id, authority, port, sources):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": [], "paths": [], "aliases": [],
        "sources": [
            {"source": source, "observed_at": None, "evidence": f"{source} sighting", "query": None}
            for source in sources
        ],
        "meta": {}, "ssl": None,
    }


def _state_row(target_id, host, port):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": "ALIVE_MCP",
        "evidence": {"reason": "RV19 fixture row"}, "dark_hosts": [],
        "liveness": "HTTP_OK", "mcp_state": "MCP_OPEN", "framework": None,
        "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": None,
    }


def _capture(target_id, host):
    return {
        "target_id": target_id, "ip": None, "port": 443,
        "host": host, "path": "/mcp", "final_host": host,
        "final_path": "/mcp", "method": "MODERN", "layer_reached": "http",
        "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
        "http_status": 200, "headers": {"mcp-session-id": "xyz"},
        "body_snippet": '{"jsonrpc":"2.0","result":{}}', "tier": "high",
        "error": None, "cert_valid": True, "observed_at": "2026-08-24T00:00:00+00:00",
    }


HOSTS = [
    ("rv19a.workers.dev:443", "rv19a.workers.dev", ["registry:acme"]),
    ("rv19b.workers.dev:443", "rv19b.workers.dev", ["shodan", "censys"]),
    ("rv19c.vercel.app:443", "rv19c.vercel.app", ["censys_web"]),
    ("rv19d.vercel.app:443", "rv19d.vercel.app", ["crtsh"]),
]


def build_seed():
    return [_seed_row(target_id, host, 443, sources) for target_id, host, sources in HOSTS]


def build_state():
    return [_state_row(target_id, host, 443) for target_id, host, _sources in HOSTS]


def build_verdicts():
    return []


def build_captures():
    return [_capture(target_id, host) for target_id, host, _sources in HOSTS]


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
