#!/usr/bin/env python3
"""T20 reference measurement: what the seed query's signal actually is, and
what dropping port:443/relying on other fields would cost.

Regenerate:
    python tests/fixtures/t20_reference/measure_query_hardening.py \
        > tests/fixtures/t20_reference/query_hardening.json

Reads the raw Shodan exports directly (not this repo's data/, which a prior
--dry-run has overwritten with a 2-record fixture seed - see FINDINGS.md's
"data hygiene" note), same precedent as T21/T22's reference scripts.
"""
import gzip
import json
import re
import sys

TLS_EXPORT = "/data/dev/air/mcp-hits-tls.json.gz"       # port:443, the real seed
NON_TLS_EXPORT = "/data/dev/air/mcp-hits.json.gz"       # port:80 sibling, honeypot-heavy
NON_TLS_SAMPLE = 1000  # the export is large; the honeypot fleet saturates a small sample

_EXPOSE_RE = re.compile(r'^access-control-expose-headers:\s*(.*)$', re.I | re.M)
_ALLOW_RE = re.compile(r'^access-control-allow-headers:\s*(.*)$', re.I | re.M)


def _records(path):
    with gzip.open(path, "rt") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def measure():
    total = 0
    literal_session_header = 0
    expose_names_session = 0
    allow_names_session = 0
    product_present = 0
    server_present = 0
    headers_hash_present = 0
    jsonrpc_mentions = 0
    html_leaks_session_id = 0
    honeypot_tagged_tls = 0

    for rec in _records(TLS_EXPORT):
        total += 1
        http = rec.get("http") or {}
        headers = http.get("headers") or {}
        lowered = {k.lower(): (v or "") for k, v in headers.items()}
        data = rec.get("data") or ""

        if "mcp-session-id" in lowered:
            literal_session_header += 1
        m = _EXPOSE_RE.search(data)
        if m and "mcp-session-id" in m.group(1).lower():
            expose_names_session += 1
        m = _ALLOW_RE.search(data)
        if m and "mcp-session-id" in m.group(1).lower():
            allow_names_session += 1
        if http.get("product"):
            product_present += 1
        if http.get("server"):
            server_present += 1
        if http.get("headers_hash") is not None:
            headers_hash_present += 1
        if "jsonrpc" in json.dumps(rec).lower():
            jsonrpc_mentions += 1
        if "mcp-session-id" in (http.get("html") or "").lower():
            html_leaks_session_id += 1
        if any("honeypot" in t for t in (rec.get("tags") or [])):
            honeypot_tagged_tls += 1

    non_tls_total = 0
    non_tls_honeypot = 0
    for rec in _records(NON_TLS_EXPORT):
        if non_tls_total >= NON_TLS_SAMPLE:
            break
        non_tls_total += 1
        if any("honeypot" in t for t in (rec.get("tags") or [])):
            non_tls_honeypot += 1

    return {
        "num_targets": total,
        "literal_mcp_session_id_response_header": literal_session_header,
        "access_control_expose_headers_naming_session_id": expose_names_session,
        "access_control_allow_headers_naming_session_id": allow_names_session,
        "product_field_present": product_present,
        "server_field_present": server_present,
        "headers_hash_field_present": headers_hash_present,
        "jsonrpc_mentions_anywhere": jsonrpc_mentions,
        "http_html_leaks_session_id": html_leaks_session_id,
        "honeypot_tagged_in_tls_export": honeypot_tagged_tls,
        "non_tls_sibling_sample_size": non_tls_total,
        "non_tls_sibling_honeypot_tagged": non_tls_honeypot,
    }


if __name__ == "__main__":
    json.dump(measure(), sys.stdout, indent=2)
    sys.stdout.write("\n")
