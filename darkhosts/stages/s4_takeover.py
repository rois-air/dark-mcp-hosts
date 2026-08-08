"""Stage 4: takeover verdict for the dark subset only.

Two lanes, evaluated per dark target (NO_DNS, DANGLING_CNAME, DEAD_A_RECORD):
  A - RDAP_UNREGISTERED: the target's registrable domain is itself
      unregistered, so the whole domain is purchasable outright. Confidence
      high, and this takes priority over Lane B - it needs no manual
      confirmation, so it is checked first and short-circuits Lane B (and
      its GET) entirely when it hits.
  B - PROVIDER_FINGERPRINT: the final CNAME target matches a known hosting
      platform (darkhosts.platforms), optionally confirmed by one HTTP GET
      to that platform's own hostname matching its not-found body
      fingerprint. `platform` is populated whenever the CNAME matches a
      known host, claimable or not; not_claimable/manual platforms never
      come out takeoverable (enforced already in platforms.json).

DEAD_A_RECORD with neither lane confirming anything is a live IP that
merely refused every connection - takeoverable=false, confidence=low,
flagged for manual review rather than silently dropped.
"""
import asyncio

import dns.asyncresolver
import httpx

from .. import config, rdap
from ..adapters import is_ephemeral_tunnel
from ..platforms import match_body, match_cname
from ..util_io import read_jsonl, read_stage, write_stage
from ..util_net import TokenBucket
from .s3_classify import host_dark_reason, is_ip_literal, target_id_for_capture

# Not a full public-suffix-list lookup (that needs tldextract, which this
# project deliberately doesn't depend on - see rdap.py). Good enough for the
# common ccTLD second-level shapes (co.uk, com.au, ...); anything more exotic
# falls back to the last two labels.
_MULTI_LABEL_SLDS = {"co", "com", "org", "net", "gov", "edu", "ac", "mil"}

# Provider reverse-DNS / wildcard hostnames: they belong to the hosting platform,
# embed the server IP, and are never a registrable-domain takeover. A dark target
# often carries one of these (an EC2 PTR that still resolves) alongside the
# deployer's own hostname that has gone NXDOMAIN — so the generic name must not
# out-vote the deployer's when picking which domain to RDAP, or stage 4 checks
# amazonaws.com (registered) and misses an abandoned customer domain.
_PROVIDER_GENERIC_SUFFIXES = (
    ".compute.amazonaws.com",
    ".compute-1.amazonaws.com",
    ".compute.amazonaws.com.cn",
    ".elb.amazonaws.com",
    ".awsglobalaccelerator.com",
    ".googleusercontent.com",
    ".linodeusercontent.com",
    ".vultrusercontent.com",
    ".your-server.de",
    ".compute.hwclouds-dns.com",
    ".nip.io",
    ".sslip.io",
)


def _is_provider_generic(host):
    return any(host.endswith(suffix) for suffix in _PROVIDER_GENERIC_SUFFIXES)


def _dark_hosts(host_dns):
    """Every candidate name on a target that is DNS-dark (buyable/claimable),
    provider-generic names excluded (their registrable domain — amazonaws.com,
    etc. — is registered and never a takeover). Returns [(host, dns, reason)]
    sorted, so each dark name is judged on its own instead of one being picked
    to represent — and mask — the rest.
    """
    dark = []
    for host, dns in host_dns.items():
        if is_ip_literal(host):
            continue  # a bare IP is not a buyable/claimable name
        if is_ephemeral_tunnel(host):
            continue  # a rotating tunnel lease, not a domain anyone lets lapse
        reason = host_dark_reason(dns)
        if reason and not _is_provider_generic(host):
            dark.append((host, dns, reason))
    return sorted(dark)


def _registrable_domain(host):
    labels = host.strip(".").split(".")
    if len(labels) < 2:
        return host
    if len(labels[-1]) == 2 and len(labels) >= 3 and labels[-2] in _MULTI_LABEL_SLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _load_host_dns(captures_path):
    """target_id -> {host: dns_result}, first capture seen per host."""
    by_target = {}
    for capture in read_jsonl(captures_path):
        host = capture.get("host")
        if host is None:
            continue
        hosts = by_target.setdefault(target_id_for_capture(capture), {})
        hosts.setdefault(host, capture["dns"])
    return by_target


async def _confirm_body(client, host, contact, bucket):
    """One GET to the platform's own hostname, capped like stage 2's
    body_snippet. Returns None (never raises) on any connection failure -
    that just means the body lane can't confirm, not that the walk stops.
    """
    headers = {"User-Agent": config.user_agent_for(contact)}
    try:
        async with bucket:
            resp = await client.get(f"https://{host}/", headers=headers)
    except Exception:
        return None
    body = bytes(resp.content or b"")[:2048]
    return body.decode("utf-8", errors="ignore")


async def _build_verdict_for_host(host, dns_result, dark_reason, client, contact,
                                  bucket, rdap_bootstrap, resolver=None):
    """Takeover verdict for ONE dark name, judged on its own DNS evidence —
    never on a sibling host or a target-level status.
    """
    cname_chain = dns_result.get("cname_chain") or []
    final_target = cname_chain[-1] if cname_chain else host

    domain = _registrable_domain(host)
    rdap_status = await rdap.lookup(
        domain, client, contact, bootstrap=rdap_bootstrap, bucket=bucket,
        resolver=resolver)

    cname_platform = match_cname(final_target) if final_target else None

    if rdap_status == rdap.UNREGISTERED:
        return {
            "takeoverable": True,
            "method": "RDAP_UNREGISTERED",
            "platform": cname_platform["platform"] if cname_platform else None,
            "confidence": "high",
            "review": False,
        }, rdap_status

    body_platform = None
    if cname_platform and cname_platform["vulnerable"] and cname_platform["confirmation"] == "body":
        body = await _confirm_body(client, final_target, contact, bucket)
        if body:
            body_platform, _snippet = match_body(body)

    if cname_platform:
        both_match = body_platform is not None and body_platform["platform"] == cname_platform["platform"]
        nxdomain_confirmed = (
            cname_platform["confirmation"] == "target_nxdomain"
            and dark_reason == "DANGLING_CNAME"
        )
        if cname_platform["confirmation"] == "not_claimable":
            confidence = "low"
        elif both_match or nxdomain_confirmed:
            confidence = "high"
        else:
            confidence = "medium"
        return {
            "takeoverable": cname_platform["vulnerable"],
            "method": "PROVIDER_FINGERPRINT",
            "platform": cname_platform["platform"],
            "confidence": confidence,
            "review": False,
        }, rdap_status

    return {
        "takeoverable": False,
        "method": "NONE",
        "platform": None,
        "confidence": "low",
        "review": False,
    }, rdap_status


_REVIEW_VERDICT = {
    "takeoverable": False, "method": "NONE", "platform": None,
    "confidence": "low", "review": True,
}


def run(input_path=None, captures_path=None, output_path=None, contact=None,
        client=None, rdap_bootstrap=None, resolver=None):
    if not contact:
        raise ValueError(
            "stage 4 makes RDAP + confirmation requests and requires --contact; none was given"
        )

    input_path = input_path or config.STAGE_FILES["03"]
    captures_path = captures_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["04"]

    state = read_stage(input_path)
    status_by_target = {r["target_id"]: r["resolution_status"] for r in state}
    host_dns_by_target = _load_host_dns(captures_path)

    bucket = TokenBucket(config.HTTP_RATE_LIMIT)
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=config.HTTP_TIMEOUT)
    # A resolver drives the NS/SOA fallback for TLDs with no RDAP service. Live
    # runs get a real one; tests inject a fake (or omit it to stay RDAP-only).
    if resolver is None and owns_client:
        resolver = dns.asyncresolver.Resolver()

    async def _main():
        verdicts = []
        nonlocal rdap_bootstrap
        try:
            # Fetch the IANA RDAP bootstrap once for the whole batch (live runs pass
            # None); without this the RDAP_UNREGISTERED lane never resolves a registry.
            if rdap_bootstrap is None:
                rdap_bootstrap = await rdap.fetch_bootstrap(client, contact, bucket)
            # Judge every DARK NAME on its own, regardless of whether its IP is
            # otherwise alive — the raw per-host DNS is the authority here, not the
            # target-level status a live sibling vhost could have flipped to ALIVE.
            for target_id, host_dns in sorted(host_dns_by_target.items()):
                dark = _dark_hosts(host_dns)
                for host, dns_result, reason in dark:
                    verdict, rdap_status = await _build_verdict_for_host(
                        host, dns_result, reason, client, contact, bucket,
                        rdap_bootstrap, resolver)
                    verdicts.append({
                        "target_id": target_id, "host": host,
                        "resolution_status": reason, "rdap_status": rdap_status,
                        "judged_host": host, "verdict": verdict})
                # A target that resolves but refused every connection (DEAD_A_RECORD)
                # carries no dark name to buy — keep flagging it for manual review
                # rather than dropping it silently.
                if not dark and status_by_target.get(target_id) == "DEAD_A_RECORD":
                    verdicts.append({
                        "target_id": target_id, "host": None,
                        "resolution_status": "DEAD_A_RECORD",
                        "rdap_status": rdap.INCONCLUSIVE,
                        "judged_host": None, "verdict": dict(_REVIEW_VERDICT)})
        finally:
            if owns_client:
                await client.aclose()
        return verdicts

    verdicts = asyncio.run(_main())
    write_stage(output_path, verdicts)
    return verdicts
