"""Stage 3: classify live vs dark (pure).

Purely a function of data/02_captures.jsonl - no network, deterministic,
re-runnable. Groups captures by (ip, port) and assigns exactly one
resolution_status per target, favoring the most specific dark signal
(a dangling CNAME) over the blanket "nothing resolved" one, and never
calling anything dark on ambiguous DNS evidence (SERVFAIL/timeout ->
INCONCLUSIVE, routed to review, never a candidate).
"""
from .. import config
from ..util_io import read_jsonl, write_stage

DARK_STATUSES = {"NO_DNS", "DANGLING_CNAME", "DEAD_A_RECORD"}


def _host_dns(captures):
    """One representative dns result per host - every capture for a host
    (the dns-only miss line, or each path/method line once it resolves)
    carries the same dns dict, so the first one seen is enough.
    """
    hosts = {}
    for c in captures:
        host = c.get("host")
        if host is not None and host not in hosts:
            hosts[host] = c["dns"]
    return sorted(hosts.items())


def classify_target(captures):
    if any(c.get("tier") == "high" for c in captures):
        return "ALIVE_MCP", {"reason": "high-tier MCP capture found"}

    if any(c.get("layer_reached") == "http" for c in captures):
        return "ALIVE_NOT_MCP", {"reason": "http response received, no MCP tier"}

    host_dns = _host_dns(captures)

    dangling = [h for h, d in host_dns if d["cname_chain"] and d["status"] != "OK"]
    if dangling:
        return "DANGLING_CNAME", {
            "reason": "cname chain present but final target does not resolve",
            "hosts": dangling,
        }

    if host_dns and all(d["status"] in ("NXDOMAIN", "NO_RECORDS") for _, d in host_dns):
        return "NO_DNS", {
            "reason": "no candidate host resolved",
            "hosts": [h for h, _ in host_dns],
        }

    dead = [h for h, d in host_dns if d["status"] == "OK"]
    if dead:
        return "DEAD_A_RECORD", {
            "reason": "dns resolves but every connection failed",
            "hosts": dead,
        }

    return "INCONCLUSIVE", {
        "reason": "dns servfail/timeout only",
        "hosts": [h for h, _ in host_dns],
    }


def run(input_path=None, output_path=None):
    input_path = input_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["03"]

    grouped = {}
    for capture in read_jsonl(input_path):
        key = (capture["ip"], capture["port"])
        grouped.setdefault(key, []).append(capture)

    records = []
    for ip, port in sorted(grouped):
        status, evidence = classify_target(grouped[(ip, port)])
        records.append({
            "ip": ip,
            "port": port,
            "resolution_status": status,
            "evidence": evidence,
        })

    write_stage(output_path, records)
    return records
