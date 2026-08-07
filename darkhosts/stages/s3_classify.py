"""Stage 3: classify live vs dark (pure).

Purely a function of data/02_captures.jsonl - no network, deterministic,
re-runnable. Groups captures by (ip, port) and assigns exactly one
resolution_status per target, favoring the most specific dark signal
(a dangling CNAME) over the blanket "nothing resolved" one, and never
calling anything dark on ambiguous DNS evidence (SERVFAIL/timeout ->
INCONCLUSIVE, routed to review, never a candidate).
"""
import ipaddress

from .. import config
from ..util_io import read_jsonl, write_stage

DARK_STATUSES = {"NO_DNS", "DANGLING_CNAME", "DEAD_A_RECORD"}


def is_ip_literal(host):
    """A bare IP is never a dark *name* — you cannot buy or claim an address.
    Old captures forward-resolved IP candidates as if they were hostnames
    (NXDOMAIN), so guard against those slipping into the dark/takeover set."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_dark_reason(dns):
    """Per-host DNS darkness that enables a takeover: the NAME itself is gone
    (buy it) or its CNAME target is gone (claim it). A name that still resolves
    but whose service is merely down (DEAD_A_RECORD) is NOT dark here — the
    domain is still registered. This is per-host on purpose: a dark name can sit
    on an IP whose other vhosts are perfectly alive, and must not be masked by
    them (the one-live-host-wins collapse is exactly what hid dev.dsw.ninja).
    """
    status = dns.get("status")
    if dns.get("cname_chain") and status != "OK":
        return "DANGLING_CNAME"
    if status in ("NXDOMAIN", "NO_RECORDS"):
        return "NO_DNS"
    return None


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
    # A host that answered only over an invalid TLS cert is alive, not dark — a
    # cert error means it completed TCP and presented a cert. Flag the bad cert:
    # an expired/self-signed cert is a maintenance smell, so it is likelier to
    # lapse and go dark next time, which is exactly what we want to track.
    bad_cert = any(c.get("cert_valid") is False for c in captures)

    def alive(reason):
        evidence = {"reason": reason}
        if bad_cert:
            evidence["cert_valid"] = False
            evidence["note"] = "served on an invalid TLS cert — likelier to lapse/go dark"
        return evidence

    if any(c.get("tier") == "high" for c in captures):
        return "ALIVE_MCP", alive("high-tier MCP capture found")

    if any(c.get("layer_reached") == "http" for c in captures):
        return "ALIVE_NOT_MCP", alive("http response received, no MCP tier")

    # Reached TLS (cert presented) but the request still failed — the host is up.
    if any(c.get("layer_reached") == "tls" for c in captures):
        return "ALIVE_NOT_MCP", alive("tls handshake reached but request failed; host is up")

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
        captures = grouped[(ip, port)]
        status, evidence = classify_target(captures)
        # Per-host darkness, tracked independently of the target-level status so
        # a dark name on an otherwise-live IP stays visible (and reaches stage 4)
        # instead of being swallowed by a live sibling vhost.
        dark_hosts = [
            {"host": h, "reason": reason}
            for h, d in _host_dns(captures)
            if not is_ip_literal(h) and (reason := host_dark_reason(d))
        ]
        records.append({
            "ip": ip,
            "port": port,
            "resolution_status": status,
            "evidence": evidence,
            "dark_hosts": dark_hosts,
        })

    write_stage(output_path, records)
    return records
