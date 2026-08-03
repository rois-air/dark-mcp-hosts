"""Stage 2: MCP probe with full raw capture (the MCP-Scanner seam).

Owns the DNS + HTTP walk; imports only MCP-Scanner's pure grading logic
(fingerprint_headers/best_tier/parse_sse_json) and its candidate-host/URL
construction, because MCP-Scanner's own HTTP layer strips raw headers/bodies
and drops misses - this stage needs the full raw exchange, including every
miss, so interpretation can re-run later with zero network.

Footprint shape: walk a target's candidate hosts/paths in ranked order and
stop the whole target the moment a high-tier capture is found (mirrors
MCP-Scanner's own early-exit - no point hammering a host once it's proven
alive). A target that never lights up gets the full walk, because a
confident dark verdict needs the misses on record.
"""
import asyncio
import json
import logging
import os
import sys
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from .. import config
from ..util_io import append_jsonl, read_jsonl, read_stage
from ..util_net import TokenBucket

logger = logging.getLogger(__name__)

_RETRYABLE = (dns.exception.Timeout, dns.resolver.NoNameservers)
_MAX_CNAME_HOPS = 10

_mcp_scanner_module = None


def _load_mcp_scanner():
    """Import MCP-Scanner's grading module from MCP_SCANNER_PATH, guarding
    the sys.path insertion so a wrong path fails with a clear error instead
    of a bare ModuleNotFoundError deep in an import.
    """
    global _mcp_scanner_module
    if _mcp_scanner_module is not None:
        return _mcp_scanner_module

    path = config.MCP_SCANNER_PATH
    if not os.path.isdir(path):
        raise RuntimeError(
            f"MCP_SCANNER_PATH={path!r} is not a directory; set the MCP_SCANNER_PATH "
            "env var to an MCP-Scanner checkout containing mcp_scanner.py"
        )
    if path not in sys.path:
        sys.path.insert(0, path)
    try:
        import mcp_scanner
    except ImportError as exc:
        raise RuntimeError(
            f"could not import mcp_scanner from MCP_SCANNER_PATH={path!r}: {exc}"
        ) from exc

    _mcp_scanner_module = mcp_scanner
    return mcp_scanner


def _new_scanner(mcp_scanner, user_agent):
    """MCPServerScanner.__init__ creates an output directory as a side
    effect (os.makedirs(f'mcp_scan_results_{timestamp}')) even though we
    only want its pure candidate_hosts/construct_urls/base_url methods.
    Build it inside a scratch cwd so that directory lands in a tempdir
    instead of littering the repo, then restore cwd.
    """
    cwd = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        try:
            return mcp_scanner.MCPServerScanner("dummy", "dark-mcp-hosts", user_agent)
        finally:
            os.chdir(cwd)


# ---- DNS layer -------------------------------------------------------

async def _retry_dns(coro_fn, sleep_fn, base_delay=0.1):
    for attempt in range(config.RETRY_MAX):
        try:
            return await coro_fn()
        except _RETRYABLE:
            if attempt == config.RETRY_MAX - 1:
                raise
            await sleep_fn(base_delay * (2 ** attempt))


async def _lookup(resolver, name, rdtype, sleep_fn):
    """Resolve one (name, rdtype). Returns (records, kind)."""
    try:
        answer = await _retry_dns(lambda: resolver.resolve(name, rdtype), sleep_fn)
        return [str(r).rstrip(".") for r in answer], "ok"
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "no_records"
    except dns.exception.Timeout:
        return [], "timeout"
    except dns.resolver.NoNameservers:
        return [], "servfail"


async def _resolve_cname_chain(name, resolver, sleep_fn):
    chain = []
    current = name
    for _ in range(_MAX_CNAME_HOPS):
        records, kind = await _lookup(resolver, current, "CNAME", sleep_fn)
        if kind != "ok" or not records:
            break
        current = records[0]
        chain.append(current)
    return chain


async def resolve_host(host, resolver, sleep_fn):
    """Raw DNS evidence for one candidate host. An A/AAAA query auto-chases
    a CNAME chain, so a/aaaa already reflect whether the final target
    resolves; cname_chain is recorded separately for audit, so a later,
    offline stage can recognize a dangling CNAME without a live lookup.
    """
    a, a_kind = await _lookup(resolver, host, "A", sleep_fn)
    aaaa, aaaa_kind = await _lookup(resolver, host, "AAAA", sleep_fn)
    cname_chain = await _resolve_cname_chain(host, resolver, sleep_fn)

    if a or aaaa:
        status = "OK"
    elif "timeout" in (a_kind, aaaa_kind):
        status = "TIMEOUT"
    elif "servfail" in (a_kind, aaaa_kind):
        status = "SERVFAIL"
    elif a_kind == "nxdomain" and aaaa_kind == "nxdomain":
        status = "NXDOMAIN"
    else:
        status = "NO_RECORDS"

    return {"status": status, "a": a, "aaaa": aaaa, "cname_chain": cname_chain}


# ---- HTTP layer --------------------------------------------------------

def _layer_for_exception(exc):
    name = type(exc).__name__.lower()
    if "ssl" in name or "tls" in name or "cert" in name:
        return "tls"
    return "tcp"


def _capture_record(ip, port, host, path, method, layer_reached, dns_result,
                     http_status, headers, body_snippet, tier, error):
    return {
        "ip": ip,
        "port": port,
        "host": host,
        "path": path,
        "method": method,
        "layer_reached": layer_reached,
        "dns": dns_result,
        "http_status": http_status,
        "headers": headers,
        "body_snippet": body_snippet,
        "tier": tier,
        "error": error,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


async def _probe_get(client, url, user_agent, mcp_scanner):
    """Bare GET with the Streamable HTTP Accept header - the highest-yield
    single request there is (MCP-Scanner's check_mcp_get). Grades against
    the body already capped at 2048 bytes, matching MCP-Scanner's own read
    cap, instead of issuing a second full-body request.
    """
    headers = {
        "Accept": mcp_scanner.MCP_ACCEPT,
        "Cache-Control": "no-cache",
        "User-Agent": user_agent,
    }
    try:
        resp = await client.get(url, headers=headers)
    except Exception as exc:
        return {
            "layer_reached": _layer_for_exception(exc), "http_status": None,
            "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__,
        }

    headers_dict = dict(resp.headers)
    lowered = {k.lower(): v for k, v in headers_dict.items()}
    body = bytes(resp.content or b"")[:2048]
    text = body.decode("utf-8", errors="ignore")

    signals = mcp_scanner.fingerprint_headers(headers_dict)
    payload = None
    if "event-stream" in lowered.get("content-type", ""):
        payload = mcp_scanner.parse_sse_json(text)
    if payload is None:
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            payload = None
    if isinstance(payload, dict) and payload.get("jsonrpc") == "2.0":
        signals.append(("high", "json-rpc 2.0 envelope"))

    return {
        "layer_reached": "http", "http_status": resp.status_code,
        "headers": headers_dict, "body_snippet": text,
        "tier": mcp_scanner.best_tier(signals), "error": None,
    }


async def _probe_post(client, url, user_agent, mcp_scanner):
    """POST initialize and read the (possibly SSE) reply."""
    init_request = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": mcp_scanner.MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "dark-mcp-hosts", "version": "1.0"},
        },
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": mcp_scanner.MCP_ACCEPT,
        "User-Agent": user_agent,
    }
    try:
        resp = await client.post(url, headers=headers, json=init_request)
    except Exception as exc:
        return {
            "layer_reached": _layer_for_exception(exc), "http_status": None,
            "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__,
        }

    headers_dict = dict(resp.headers)
    body = bytes(resp.content or b"")[:2048]
    text = body.decode("utf-8", errors="ignore")

    signals = mcp_scanner.fingerprint_headers(headers_dict)
    data = mcp_scanner.parse_sse_json(text)
    if data is None:
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            data = None
    if isinstance(data, dict) and data.get("jsonrpc") == "2.0":
        signals.append(("high", "initialize result" if "result" in data
                         else "json-rpc 2.0 error to initialize"))

    return {
        "layer_reached": "http", "http_status": resp.status_code,
        "headers": headers_dict, "body_snippet": text,
        "tier": mcp_scanner.best_tier(signals), "error": None,
    }


# ---- orchestration -------------------------------------------------------

def _capture_key(record):
    return (record["ip"], record["port"], record.get("host"),
            record.get("path"), record.get("method"))


async def _probe_target(seed, scanner, mcp_scanner, resolver, client, bucket,
                         user_agent, sleep_fn, output_path, existing_by_key, dns_cache):
    ip, port = seed["ip"], seed["port"]
    shodan_like = {**seed, "ip_str": ip}
    scheme = urlsplit(scanner.base_url(shodan_like)).scheme
    hosts = scanner.candidate_hosts(shodan_like)

    for host in hosts:
        miss_key = (ip, port, host, None, None)
        if miss_key in existing_by_key:
            continue  # already known not to resolve; nothing more to learn

        dns_result = dns_cache.get((ip, port, host))
        if dns_result is None:
            dns_result = await resolve_host(host, resolver, sleep_fn)
            dns_cache[(ip, port, host)] = dns_result
            if dns_result["status"] != "OK":
                record = _capture_record(ip, port, host, None, None, "dns",
                                          dns_result, None, {}, "", None, None)
                append_jsonl(output_path, record)
                existing_by_key[miss_key] = record
                continue

        found_high = False
        made_request = False
        for path in mcp_scanner.MCP_PATHS:
            url = f"{scheme}://{host}:{port}{path}"

            get_key = (ip, port, host, path, "GET")
            cached = existing_by_key.get(get_key)
            if cached is None:
                if made_request:
                    await sleep_fn(config.PER_HOST_DELAY)
                async with bucket:
                    get_result = await _probe_get(client, url, user_agent, mcp_scanner)
                made_request = True
                record = _capture_record(ip, port, host, path, "GET",
                                          get_result["layer_reached"], dns_result,
                                          get_result["http_status"], get_result["headers"],
                                          get_result["body_snippet"], get_result["tier"],
                                          get_result["error"])
                append_jsonl(output_path, record)
                existing_by_key[get_key] = record
            else:
                get_result = cached

            if get_result["tier"] == "high":
                found_high = True
                break

            # A connection that never reached HTTP won't behave differently
            # on a second request to the same dead endpoint - skip the POST.
            if get_result["layer_reached"] != "http":
                continue

            post_key = (ip, port, host, path, "POST")
            cached = existing_by_key.get(post_key)
            if cached is None:
                if made_request:
                    await sleep_fn(config.PER_HOST_DELAY)
                async with bucket:
                    post_result = await _probe_post(client, url, user_agent, mcp_scanner)
                made_request = True
                record = _capture_record(ip, port, host, path, "POST",
                                          post_result["layer_reached"], dns_result,
                                          post_result["http_status"], post_result["headers"],
                                          post_result["body_snippet"], post_result["tier"],
                                          post_result["error"])
                append_jsonl(output_path, record)
                existing_by_key[post_key] = record
            else:
                post_result = cached

            if post_result["tier"] == "high":
                found_high = True
                break

        if found_high:
            break


def run(input_path=None, output_path=None, contact=None, resolver=None,
        client=None, sleep_fn=None):
    if not contact:
        raise ValueError(
            "stage 2 probes hosts over the network and requires --contact; none was given"
        )

    input_path = input_path or config.STAGE_FILES["01"]
    output_path = output_path or config.STAGE_FILES["02"]
    sleep_fn = sleep_fn or asyncio.sleep

    mcp_scanner = _load_mcp_scanner()
    user_agent = config.user_agent_for(contact)
    scanner = _new_scanner(mcp_scanner, user_agent)

    seed_records = read_stage(input_path)
    existing_by_key = {_capture_key(r): r for r in read_jsonl(output_path)}
    dns_cache = {
        (r["ip"], r["port"], r["host"]): r["dns"]
        for r in existing_by_key.values() if r.get("path") is not None
    }

    resolver = resolver or dns.asyncresolver.Resolver()
    bucket = TokenBucket(config.HTTP_RATE_LIMIT)

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=config.HTTP_TIMEOUT)

    # Probe distinct targets concurrently; the semaphore bounds fan-out. Appends
    # and the shared dedup dicts carry no `await`, so within one event loop they are
    # atomic — no lock needed. Per-target errors are isolated so one bad host cannot
    # abort a census of thousands.
    sem = asyncio.Semaphore(config.PROBE_CONCURRENCY)

    async def _one(seed):
        async with sem:
            try:
                await _probe_target(seed, scanner, mcp_scanner, resolver, client,
                                     bucket, user_agent, sleep_fn, output_path,
                                     existing_by_key, dns_cache)
            except Exception:
                logger.exception("probe failed for %s:%s",
                                 seed.get("ip"), seed.get("port"))

    async def _main():
        try:
            await asyncio.gather(*(_one(s) for s in seed_records))
        finally:
            if owns_client:
                await client.aclose()

    asyncio.run(_main())
