"""Offline generator for volume_projection.json (T15's >=30% request-volume
acceptance criterion). Run by hand against the real, frozen
data/02_captures.jsonl (never committed - see README's baseline-coupling
note); only this script's small derived output is committed.

Replays the T15 walk decision (PRIMARY_PATHS, then LEGACY_PATHS gated on
THIS host's own signal, POST-first with GET-fallback-on-{400,404,405}, bare
IP appended last, early exit on a high tier or a hard TCP failure) against
the per-(host,path) evidence recorded for each real target, using the actual
production constants from darkhosts.stages.s2_probe so this number tracks
the real code instead of drifting stale. What's necessarily re-derived here
(not imported) is the CONTROL FLOW itself - production is a reactive,
one-request-at-a-time async walk that can't be "asked" what it would do
without actually issuing the request; this is a synchronous replay of that
same control flow over already-recorded evidence.
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))
from darkhosts.stages.s2_probe import PRIMARY_PATHS, LEGACY_PATHS, _HTTP_FALLBACK_STATUSES

CAPTURES = "/data/dev/dark-mcp-hosts/data/02_captures.jsonl"
OUT = os.path.join(os.path.dirname(__file__), "volume_projection.json")

_TIER_ORDER = {"low": 1, "medium": 2, "high": 3}


def _load_targets(path):
    targets = collections.OrderedDict()
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            if r.get("path") is None:  # DNS-only record, no HTTP request made
                continue
            targets.setdefault((r["ip"], r["port"]), []).append(r)
    return targets


def _evidence(captures):
    """(ip,port) capture list -> (ordered host list, {host: {path: info}})."""
    host_order = []
    seen = set()
    by_host_path = collections.defaultdict(dict)
    for r in captures:
        h = r["host"]
        if h not in seen:
            seen.add(h)
            host_order.append(h)
        info = by_host_path[h].setdefault(
            r["path"], {"tier": None, "post_status": None, "layer": None, "error": None})
        if r.get("tier") and _TIER_ORDER.get(r["tier"], 0) > _TIER_ORDER.get(info["tier"], 0):
            info["tier"] = r["tier"]
        if r["method"] == "POST":
            info["post_status"] = r.get("http_status")
            info["layer"] = r.get("layer_reached")
            info["error"] = r.get("error")
        elif r["method"] == "GET" and info["layer"] is None:
            info["layer"] = r.get("layer_reached")
            info["error"] = r.get("error")
    return host_order, by_host_path


def _walk_one_host(by_path):
    """Requests this host's own primary+legacy walk would make, and whether
    it ends the whole target (found a high tier or a hard TCP failure)."""
    requests = 0
    any_signal = False
    for path in PRIMARY_PATHS:
        info = by_path.get(path)
        requests += 1  # mandatory POST (T14)
        if info is None:
            continue
        if info["post_status"] in _HTTP_FALLBACK_STATUSES:
            requests += 1  # GET fallback
        if info["tier"] == "high":
            return requests, True, False
        if info["tier"] is not None:
            any_signal = True
        if info["layer"] == "tcp" and info["error"]:
            return requests, False, True
    if any_signal:
        for path in LEGACY_PATHS:
            info = by_path.get(path)
            requests += 1
            if info is None:
                continue
            if info["post_status"] in _HTTP_FALLBACK_STATUSES:
                requests += 1
            if info["tier"] == "high":
                return requests, True, False
    return requests, False, False


def project(targets):
    baseline_total = 0
    projected_total = 0
    for (ip, port), captures in targets.items():
        baseline_total += len(captures)
        host_order, by_host_path = _evidence(captures)
        hosts = host_order if ip in host_order else host_order + [ip]
        for host in hosts:
            requests, found_high, hard_tcp_fail = _walk_one_host(by_host_path.get(host, {}))
            projected_total += requests
            if found_high or hard_tcp_fail:
                break
    return baseline_total, projected_total


if __name__ == "__main__":
    targets = _load_targets(CAPTURES)
    line_count = sum(len(v) for v in targets.values())
    baseline_total, projected_total = project(targets)
    result = {
        "baseline_02_captures_line_count_with_path": line_count,
        "num_targets": len(targets),
        "baseline_total_requests": baseline_total,
        "projected_total_requests": projected_total,
        "reduction": round(1 - projected_total / baseline_total, 4),
    }
    json.dump(result, open(OUT, "w"), indent=2)
    print(json.dumps(result, indent=2))
