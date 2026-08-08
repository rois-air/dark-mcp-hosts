"""Offline generator for cors_blind_spot.json (T22's CORS/Origin blind-spot
measurement). Run by hand against the real, frozen seed export and
data/02_captures.jsonl (neither committed - see README's baseline-coupling
note); only this script's small derived output is committed.

Answers: how many targets show real MCP endpoint proof (tier=="high" -
mcp-session-id/mcp-protocol-version as an actual response header, or a
JSON-RPC envelope) ONLY via stage 2's active probe (Origin header + /mcp,
/mcp/sse, etc.) and NOT in the passive Shodan seed banner itself (root path,
whatever Origin Shodan's own crawler happened to send). That is the measured
size of "MCP evidence the seed query could never have produced" - replacing
the 1.3%-observed/25%-assumed argument with a number, broken down by the
seed banner's own stack fingerprint (Server header, or its absence).

Both source counts and the CORS-token-carrying-by-stack breakdown are cross-
checked against the counts already cited in prd.json's T22 description
(Express 685/686, no-Server-header 1525/1559, nginx 500/514, Google Frontend
57/60, cloudflare 3/3, uvicorn 8/31) - this script reproduces those exactly,
confirming the bucket/token logic below matches how those numbers were
originally derived, before computing the NEW number this story asks for.
"""
import gzip
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))
from darkhosts import config

sys.path.insert(0, config.MCP_SCANNER_PATH)
import mcp_scanner  # noqa: E402  (path insert must precede this import)

SEED_EXPORT = "/data/dev/air/mcp-hits-tls.json.gz"
CAPTURES = "/data/dev/dark-mcp-hosts/data/02_captures.jsonl"
OUT = os.path.join(os.path.dirname(__file__), "cors_blind_spot.json")

STACK_BUCKETS = ("uvicorn", "Express", "nginx", "no-Server", "Google Frontend", "cloudflare")

CORS_KEYS = ("access-control-expose-headers", "access-control-allow-headers")
CORS_TOKENS = ("mcp-session-id", "mcp-protocol-version")


def _parse_raw_headers(data):
    """The raw `data` banner is the literal HTTP response text Shodan
    recorded - status line, headers, blank line, body. Parse ONLY this, per
    T22's own requirement: the structured `http.headers` dict Shodan also
    ships is empty for 311/2,298 records (121 of them Express), so reading
    it anywhere undercounts every stack by up to 13.5%."""
    if not data:
        return {}
    head = data.split("\r\n\r\n", 1)[0]
    headers = {}
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def _buckets_for(headers):
    """Independent (non-exclusive) stack signals - a record can be both
    no-Server AND Express, since Express does not set a Server header at
    all by default. Matches the buckets prd.json's T22 description names."""
    server = (headers.get("server") or "").lower()
    powered_by = (headers.get("x-powered-by") or "").lower()
    buckets = []
    if server == "uvicorn":
        buckets.append("uvicorn")
    if powered_by == "express":
        buckets.append("Express")
    if "nginx" in server:
        buckets.append("nginx")
    if not server:
        buckets.append("no-Server")
    if server == "google frontend":
        buckets.append("Google Frontend")
    if server == "cloudflare":
        buckets.append("cloudflare")
    return buckets


def _carries_cors_mcp_token(headers):
    for key in CORS_KEYS:
        value = headers.get(key, "").lower()
        if any(token in value for token in CORS_TOKENS):
            return True
    return False


def _load_seed(path):
    seed = {}
    with gzip.open(path, "rt") as f:
        for line in f:
            rec = json.loads(line)
            key = (str(rec.get("ip_str") or rec.get("ip")), rec.get("port"))
            headers = _parse_raw_headers(rec.get("data", ""))
            tier = mcp_scanner.best_tier(mcp_scanner.fingerprint_headers(headers))
            seed[key] = {
                "buckets": _buckets_for(headers),
                "tier": tier,
                "carries_cors_token": _carries_cors_mcp_token(headers),
            }
    return seed


def _stage2_high_targets(path, known_keys):
    high = set()
    all_seen = set()
    with open(path) as f:
        for line in f:
            rec = json.loads(line)
            key = (rec["ip"], rec["port"])
            if key not in known_keys:
                continue  # not a real seed target (e.g. dry-run contamination)
            all_seen.add(key)
            if rec.get("tier") == "high":
                high.add(key)
    return all_seen, high


def measure(seed, targets, stage2_high):
    seed_high = {k for k in targets if seed[k]["tier"] == "high"}
    delta = stage2_high - seed_high

    cors_token_by_stack = {b: {"carrying": 0, "population": 0} for b in STACK_BUCKETS}
    delta_by_stack = {b: {"delta": 0, "population": 0} for b in STACK_BUCKETS}
    for key in targets:
        rec = seed[key]
        for b in rec["buckets"]:
            cors_token_by_stack[b]["population"] += 1
            delta_by_stack[b]["population"] += 1
            if rec["carries_cors_token"]:
                cors_token_by_stack[b]["carrying"] += 1
            if key in delta:
                delta_by_stack[b]["delta"] += 1

    return {
        "num_targets": len(targets),
        "stage2_high_tier_targets": len(stage2_high),
        "seed_already_high_tier_targets": len(seed_high),
        "delta_targets": len(delta),
        "delta_rate": round(len(delta) / len(targets), 4),
        "delta_by_stack": delta_by_stack,
        "seed_cors_mcp_token_by_stack": cors_token_by_stack,
    }


if __name__ == "__main__":
    seed = _load_seed(SEED_EXPORT)
    targets, stage2_high = _stage2_high_targets(CAPTURES, set(seed))
    result = measure(seed, targets, stage2_high)
    json.dump(result, open(OUT, "w"), indent=2)
    print(json.dumps(result, indent=2))
