"""Generator for D01's committed synthetic snapshot fixtures - offline, run
by hand (mirrors T19/T20/T22/T23's own generate_*.py precedent).

`snapshots/` is gitignored and machine-local, so the real census can't be
test data. This builds a scrubbed-by-construction ~12-target snapshot
(.example hostnames, TEST-NET-3 addresses) exercising every shape the D01
loader (and later D-stories reusing this same fixture) need: a host-arm-
shaped row with an IP + meta.org, a web-arm-shaped row with no IP and empty
meta, a NO_DNS dark row and a DANGLING_CNAME dark row (each with a verdict),
a DEAD_A_RECORD row (verdict, but not per-name dark), an INCONCLUSIVE row
(never dark), a multi-port host with mixed mcp_state, and a vhost-sensitive
plus an inert capture group sharing one IP:port each.

Deterministic - no randomness/timestamps - so the committed JSON is
reproducible byte-for-byte from this script. Also writes a sibling
directory with one byte of SHA256SUMS flipped, for the mismatch test.
"""
import hashlib
import json
import os

HERE = os.path.dirname(__file__)
GOOD_DIR = HERE
CORRUPT_DIR = os.path.join(os.path.dirname(HERE), "analysis_snapshot_corrupt_sha")

MANIFEST = {
    "snapshot": "analysis_snapshot",
    "taken_at": "2026-08-01",
    "why": "Synthetic ~12-target fixture for the analysis loader (D01) - "
           "scrubbed by construction (.example hostnames, TEST-NET-3 addresses).",
    "code_commit": "0000000000000000000000000000000000000000",
    "code_commit_subject": "fixture: analysis loader synthetic snapshot",
    "stages_run": [1, 2, 3, 4],
    "seed": {
        "sources": ["shodan", "censys"], "targets": 12,
        # 8 shodan-sourced + 4 censys-sourced rows below - kept in sync by hand,
        # this is a fixture, not a computed pipeline artifact.
        "source_counts": {"shodan": 8, "censys": 4},
    },
}

_SHODAN_SOURCE = {
    "source": "shodan", "observed_at": "2026-07-15T00:00:00Z",
    "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id",
}
_CENSYS_SOURCE = {
    "source": "censys", "observed_at": "2026-07-20T00:00:00Z",
    "evidence": "low: modelcontextprotocol in response body",
    "query": "host.services.endpoints.http.body: \"modelcontextprotocol\"",
}


def _seed_row(target_id, authority, port, connect_ips, meta, sources, aliases=None):
    return {
        "target_id": target_id, "authority": authority, "port": port, "kind": "name",
        "connect_ips": connect_ips, "paths": [], "aliases": aliases or [],
        "sources": sources, "meta": meta, "ssl": None,
    }


def _state_row(target_id, host, port, resolution_status, evidence, dark_hosts,
                liveness, mcp_state, framework=None, cors_scope=None,
                protocol_version=None, protocol_version_source=None):
    return {
        "target_id": target_id, "host": host, "port": port,
        "resolution_status": resolution_status, "evidence": evidence,
        "dark_hosts": dark_hosts, "liveness": liveness, "mcp_state": mcp_state,
        "framework": framework, "cors_scope": cors_scope,
        "oauth_resource_metadata": None, "oauth_implied_host": None,
        "oauth_implied_path": None, "modern_supported_versions": None,
        "protocol_version": protocol_version,
        "protocol_version_source": protocol_version_source,
        "protocol_version_offered": "2025-11-25",
    }


def _verdict_row(target_id, host, resolution_status, rdap_status, judged_host,
                  takeoverable, method, platform, confidence, review):
    return {
        "target_id": target_id, "host": host, "resolution_status": resolution_status,
        "rdap_status": rdap_status, "judged_host": judged_host,
        "verdict": {
            "takeoverable": takeoverable, "method": method, "platform": platform,
            "confidence": confidence, "review": review,
        },
    }


def build_seed():
    return [
        _seed_row("host1.example:443", "host1.example", 443, ["203.0.113.10"],
                  {"org": "Example Hosting LLC", "isp": "Example Hosting LLC", "asn": "AS64500"},
                  [_SHODAN_SOURCE], aliases=["www.host1.example"]),
        _seed_row("host1.example:8080", "host1.example", 8080, ["203.0.113.10"],
                  {"org": "Example Hosting LLC", "isp": "Example Hosting LLC", "asn": "AS64500"},
                  [_SHODAN_SOURCE]),
        _seed_row("web1.example:443", "web1.example", 443, [], {}, [_CENSYS_SOURCE]),
        _seed_row("web2.example:80", "web2.example", 80, [], {}, [_CENSYS_SOURCE]),
        _seed_row("dark1.example:443", "dark1.example", 443, [], {}, [_SHODAN_SOURCE]),
        _seed_row("dark2.example:443", "dark2.example", 443, [], {}, [_SHODAN_SOURCE]),
        _seed_row("vhosta.example:443", "vhosta.example", 443, ["203.0.113.50"],
                  {"org": "Example Cloud Org"}, [_SHODAN_SOURCE]),
        _seed_row("vhostb.example:443", "vhostb.example", 443, ["203.0.113.50"],
                  {"org": "Example Cloud Org"}, [_SHODAN_SOURCE]),
        _seed_row("inerta.example:443", "inerta.example", 443, ["203.0.113.60"],
                  {"org": "Example Cloud Org"}, [_CENSYS_SOURCE]),
        _seed_row("inertb.example:443", "inertb.example", 443, ["203.0.113.60"],
                  {"org": "Example Cloud Org"}, [_CENSYS_SOURCE]),
        _seed_row("dead1.example:443", "dead1.example", 443, ["203.0.113.70"],
                  {"org": "Example Hosting LLC"}, [_SHODAN_SOURCE]),
        _seed_row("inconclusive1.example:443", "inconclusive1.example", 443, [], {},
                  [_SHODAN_SOURCE]),
    ]


def build_state():
    return [
        _state_row("host1.example:443", "host1.example", 443, "ALIVE_MCP",
                   {"reason": "high-tier MCP capture on /mcp"}, [], "HTTP_OK", "MCP_OPEN",
                   framework="FastMCP/uvicorn", cors_scope="global",
                   protocol_version="2025-11-25", protocol_version_source="initialize_reply"),
        _state_row("host1.example:8080", "host1.example", 8080, "ALIVE_NOT_MCP",
                   {"reason": "MCP evidence present but endpoint unreached"}, [],
                   "HTTP_OK", "MCP_PRESENT_UNREACHED"),
        _state_row("web1.example:443", "web1.example", 443, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier"}, [],
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("web2.example:80", "web2.example", 80, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier"}, [],
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("dark1.example:443", "dark1.example", 443, "NO_DNS",
                   {"reason": "NXDOMAIN on all candidate hosts"}, ["dark1.example"],
                   "NO_DNS", "UNREACHABLE"),
        _state_row("dark2.example:443", "dark2.example", 443, "DANGLING_CNAME",
                   {"reason": "CNAME chain final target does not resolve"}, ["dark2.example"],
                   "NO_DNS", "UNREACHABLE"),
        _state_row("vhosta.example:443", "vhosta.example", 443, "ALIVE_MCP",
                   {"reason": "high-tier MCP capture on /mcp", "note": "vhost-sensitive"}, [],
                   "HTTP_OK", "MCP_OPEN"),
        _state_row("vhostb.example:443", "vhostb.example", 443, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier",
                    "note": "vhost-sensitive: different content at same ip:port"}, [],
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("inerta.example:443", "inerta.example", 443, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier"}, [],
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("inertb.example:443", "inertb.example", 443, "ALIVE_NOT_MCP",
                   {"reason": "http response received, no MCP tier",
                    "note": "inert: identical response regardless of Host header"}, [],
                   "HTTP_OK", "NOT_MCP_UNVERIFIED"),
        _state_row("dead1.example:443", "dead1.example", 443, "DEAD_A_RECORD",
                   {"reason": "A record present, all connections failed"}, [],
                   "DEAD_A_RECORD", "UNREACHABLE"),
        _state_row("inconclusive1.example:443", "inconclusive1.example", 443, "INCONCLUSIVE",
                   {"reason": "SERVFAIL/timeout only, routed to review"}, [],
                   "TLS_ONLY", "INDETERMINATE_TLS"),
    ]


def build_verdicts():
    return [
        _verdict_row("dark1.example:443", "dark1.example", "NO_DNS", "UNREGISTERED",
                     "dark1.example", True, "RDAP_UNREGISTERED", None, "high", False),
        _verdict_row("dark2.example:443", "dark2.example", "DANGLING_CNAME", "REGISTERED",
                     "dark2.example", True, "PROVIDER_FINGERPRINT", "generic-paas.example",
                     "medium", False),
        _verdict_row("dead1.example:443", None, "DEAD_A_RECORD", "INCONCLUSIVE", None,
                     False, "NONE", None, "low", True),
    ]


def build_captures():
    """A vhost-sensitive group (same ip:port, different Host -> different body) and
    an inert group (same ip:port, different Host -> identical body), plus a
    DNS-layer miss for the NO_DNS dark row. Not loaded by D01 (that's D03's
    captures table) - present so those later stories can reuse this fixture.
    """
    common = {
        "ip": None, "path": "/mcp", "final_host": None, "final_path": "/mcp",
        "method": "MODERN", "layer_reached": "http",
        "dns": {"status": "LITERAL", "a": [], "aaaa": [], "cname_chain": []},
        "error": None, "cert_valid": True, "observed_at": "2026-08-01T00:00:00+00:00",
    }
    rows = []

    row = dict(common)
    row.update(target_id="vhosta.example:443", ip="203.0.113.50", port=443,
               host="vhosta.example", final_host="vhosta.example", http_status=406,
               headers={"content-type": "application/json", "mcp-session-id": "abc"},
               body_snippet='{"jsonrpc":"2.0","result":{}}', tier="high")
    rows.append(row)

    row = dict(common)
    row.update(target_id="vhostb.example:443", ip="203.0.113.50", port=443,
               host="vhostb.example", final_host="vhostb.example", http_status=404,
               headers={"content-type": "text/html"}, body_snippet="<h1>Not Found</h1>",
               tier=None)
    rows.append(row)

    row = dict(common)
    row.update(target_id="inerta.example:443", ip="203.0.113.60", port=443,
               host="inerta.example", final_host="inerta.example", http_status=404,
               headers={"content-type": "text/html"}, body_snippet="<h1>default vhost</h1>",
               tier=None)
    rows.append(row)

    row = dict(common)
    row.update(target_id="inertb.example:443", ip="203.0.113.60", port=443,
               host="inertb.example", final_host="inertb.example", http_status=404,
               headers={"content-type": "text/html"}, body_snippet="<h1>default vhost</h1>",
               tier=None)
    rows.append(row)

    row = dict(common)
    row.update(target_id="dark1.example:443", ip=None, port=443, host="dark1.example",
               final_host=None, path=None, final_path=None, method="GET",
               layer_reached="dns",
               dns={"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []},
               http_status=None, headers={}, body_snippet="", tier=None)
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


def write_corrupt_sibling(good_dir, corrupt_dir):
    write_snapshot_dir(corrupt_dir)
    sums_path = os.path.join(corrupt_dir, "SHA256SUMS")
    with open(sums_path) as f:
        lines = f.readlines()
    # Flip one hex digit of 01_seed.json's recorded digest so it no longer
    # matches the (untouched) file - the file is correct, the checksum lies.
    for i, line in enumerate(lines):
        if line.endswith("01_seed.json\n"):
            digest, rest = line.split("  ", 1)
            flipped = ("0" if digest[0] != "0" else "1") + digest[1:]
            lines[i] = f"{flipped}  {rest}"
            break
    with open(sums_path, "w") as f:
        f.writelines(lines)


if __name__ == "__main__":
    write_snapshot_dir(GOOD_DIR)
    write_corrupt_sibling(GOOD_DIR, CORRUPT_DIR)
    print(f"wrote {GOOD_DIR} and {CORRUPT_DIR}")
