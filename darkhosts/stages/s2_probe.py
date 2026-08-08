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

Per-path ladder (T14): POST initialize first - the request that actually
proves a handshake - falling back to a GET at the same URL only on
{400,404,405}, per the spec's own backwards-compatibility section. A
high-tier GET no longer short-circuits the POST: the two are independent
pieces of evidence and both get recorded.

Path list + candidate hosts (T15): PRIMARY_PATHS is trimmed to the measured-
yield order; LEGACY_PATHS only runs once THIS host already shows an MCP
signal - the gate does not propagate to sibling hosts of the same target, so
a silent host never inherits a signal seen only on a different name/IP for
the same target. The bare IP is always probed last, even alongside real
vhost names. Redirects are chased ourselves, hop by hop through the rate
bucket (see _send_with_redirects) rather than via httpx's own
follow_redirects, and a WWW-Authenticate RFC 9728 hint harvested mid-walk
gets probed for that target only. A hard TCP-layer connection failure now
stops the WHOLE target (every remaining host shares the same unreachable
IP:port), not just the current host's path walk.
"""
import asyncio
import ipaddress
import json
import logging
import os
import re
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
from .s3_classify import parse_rfc9728

logger = logging.getLogger(__name__)

_RETRYABLE = (dns.exception.Timeout, dns.resolver.NoNameservers)
_MAX_CNAME_HOPS = 10

# T15: measured marginal yield over the 58,448-capture baseline, highest first.
# /mcp and /api/mcp alone locate the vast majority of every located target; the
# tail four are cheap insurance for the rest. Re-derive this ordering after any
# probe-ladder change (T14's POST-first/redirect-follow could shift it).
PRIMARY_PATHS = ['/mcp', '/api/mcp', '/', '/mcp/', '/messages', '/mcp/sse']

# Deprioritized, NOT deleted: zero endpoint proofs across 1,539/1,839/1,357
# targets tried, at a cost of 18,973/58,448 captures (32%) - but that zero-yield
# was measured under the pre-T14 probe (GET-high early exit, no POST, no
# redirect-follow). Only walked when this host already shows an MCP signal
# (any non-null tier from the primary walk), so a real re-probe can re-measure
# whether they yield anything now, without paying the cost on the silent
# majority that shows nothing at all.
LEGACY_PATHS = ['/sse', '/mcp/stream', '/v1/mcp']

_mcp_scanner_module = None


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _req_kwargs(headers, host_header, sni):
    """Pin the request to the seed IP (already baked into the URL) while
    presenting the recorded hostname: a Host header for HTTP vhost routing and a
    TLS SNI (via httpx's sni_hostname extension, which also targets cert
    verification at the name) so the server serves that vhost's cert. A bare-IP
    candidate passes both as None and connects to the IP as-is.
    """
    h = dict(headers)
    if host_header:
        h["Host"] = host_header
    kw = {"headers": h}
    if sni:
        kw["extensions"] = {"sni_hostname": sni}
    return kw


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

def _is_cert_error(exc):
    """True if exc (or any cause/context in its chain) is a TLS certificate
    verification failure. httpx wraps ssl.SSLCertVerificationError inside an
    httpx.ConnectError, so the outer class name ('ConnectError') hides it —
    walk the chain and sniff the message too. A cert failure means the host is
    UP (it completed TCP and presented a cert), just untrusted.
    """
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        name = type(cur).__name__.lower()
        msg = str(cur).lower()
        if "ssl" in name or "certificate" in name:
            return True
        if ("certificate verify failed" in msg or "certificate_verify_failed" in msg
                or "self-signed certificate" in msg or "self signed certificate" in msg
                or "certificate has expired" in msg or "hostname mismatch" in msg):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _layer_for_exception(exc):
    if _is_cert_error(exc):
        return "tls"
    name = type(exc).__name__.lower()
    if "ssl" in name or "tls" in name or "cert" in name:
        return "tls"
    return "tcp"


def _origin_for(host_header, host):
    """The MCP spec (and browser CORS behavior it mirrors) wants an Origin
    naming the vhost being addressed - the Host header name when there is
    one, else the bare IP itself.

    Sending Origin here isn't cosmetic (T22): Shodan's own crawl sends none,
    and CORS middlewares disagree on what a missing Origin means -
    Starlette's early-returns without ever adding a header
    (starlette/middleware/cors.py: `if origin is None: await self.app(...);
    return`), while expressjs/cors pushes Access-Control-Expose-Headers
    unconditionally regardless of Origin. FastMCP does not ship
    CORSMiddleware in src/ at all (only in docs, which actively discourage
    it); vercel/mcp-handler exposes CORS only on the OAuth protected-resource
    metadata route; cloudflare/agents gates it behind an opt-in
    `routeAgentRequest(request, env, {cors: true})`. So a Starlette/FastMCP
    host's CORS-visible MCP hint (the medium tier) is invisible to a no-
    Origin crawl by construction, not by accident - measured effect in
    tests/fixtures/t22_reference/README.md. Separately, and NOT explained by
    any of the above: this project's real seed measured EVERY uvicorn-
    fingerprinted target that stage 2 proves alive as already carrying a
    real `Mcp-Session-Id` header in Shodan's own root-path banner (delta 0/31
    - see the same README) - FastMCP apparently assigns/echoes that header
    unconditionally, on a code path CORS/Origin never touches, so the
    high-tier signal was never gated the way the medium-tier CORS hint is.

    Corollary for path coverage: FastMCP's FastAPI docs push the sub-app
    mount pattern and warn against app-wide CORS, so a server mounted at
    /mcp leaves / outside the middleware entirely - part of why Shodan's
    root crawl (2,254/2,298 records at /, 986 of them 404) can't see it.
    """
    return f"https://{host_header or host}"


async def _read_reply(resp, expect_id=None):
    """Read a streamed response body, honoring config.SSE_READ_DEADLINE /
    SSE_BYTE_BUDGET so a server holding the connection open never costs more
    than a bounded amount of evidence-gathering time - whatever was read
    before the deadline/budget is kept, never discarded behind a raised
    ReadTimeout.

    A text/event-stream reply is read line by line via aiter_lines(): an
    empty `data:` field (the SSE primer/keepalive event) is skipped, and if
    `expect_id` is given, the read stops - closing the connection without
    waiting for the stream to end - as soon as a `data:` line parses as a
    JSON-RPC object whose id matches. Any other content type is read as
    plain bytes via aiter_bytes() up to the same budget/deadline.

    Returns (headers_dict, status_code, text, payload) where payload is the
    matched JSON-RPC object (SSE reply to a request with `expect_id`) or None.
    """
    headers_dict = dict(resp.headers)
    lowered = {k.lower(): v for k, v in headers_dict.items()}
    is_sse = "event-stream" in lowered.get("content-type", "").lower()
    loop = asyncio.get_running_loop()
    start = loop.time()
    total = 0
    payload = None
    parts = []

    if is_sse:
        aiter = resp.aiter_lines()
    else:
        aiter = resp.aiter_bytes()

    while total < config.SSE_BYTE_BUDGET:
        remaining = config.SSE_READ_DEADLINE - (loop.time() - start)
        if remaining <= 0:
            break
        try:
            chunk = await asyncio.wait_for(aiter.__anext__(), timeout=remaining)
        except (asyncio.TimeoutError, StopAsyncIteration):
            break
        parts.append(chunk)
        total += len(chunk)
        if not is_sse:
            continue
        if not chunk.startswith("data:"):
            continue
        data = chunk[len("data:"):].strip()
        if not data:
            continue  # SSE primer/keepalive event: no payload to parse
        try:
            candidate = json.loads(data)
        except (json.JSONDecodeError, ValueError):
            continue
        if expect_id is None or (isinstance(candidate, dict)
                                  and candidate.get("id") == expect_id):
            payload = candidate
            break

    text = "\n".join(parts) if is_sse else b"".join(parts).decode("utf-8", errors="ignore")
    return headers_dict, resp.status_code, text[:config.SSE_BYTE_BUDGET], payload


async def _send_with_redirects(client, bucket, method, url, **kw):
    """Send one request, chasing up to config.MAX_REDIRECTS redirect hops
    ourselves instead of via httpx's own follow_redirects=True.

    httpx's built-in redirect-follow issues every extra hop from inside a
    single client.stream()/send() call, with no hook to throttle them - the
    global rate-limit bucket would only ever see the FIRST request of a
    redirect chain. Driving the loop here means every hop, not just the
    first, passes through `bucket`. Reuses httpx's own `next_request` (built
    from its redirect rules - method downgrade on 303, cross-host header
    stripping) instead of reimplementing redirect semantics by hand.
    """
    request = client.build_request(method, url, **kw)
    hop = 0
    while True:
        async with bucket:
            resp = await client.send(request, stream=True, follow_redirects=False)
        if not resp.has_redirect_location or hop >= config.MAX_REDIRECTS:
            return resp
        await resp.aclose()
        request = resp.next_request
        hop += 1


async def _with_stream(client, insecure_client, bucket, method, url, headers,
                       json_body, handle, extensions=None):
    """Open a streamed request (chasing redirects, see _send_with_redirects) and
    run `handle(resp)`, retrying once with the non-verifying client on a
    TLS-cert error (a cert failure means the host is up, just untrusted).
    Returns (handle_result, cert_valid, exc, cert_seen); handle_result is None
    on a hard failure.
    """
    kw = {"headers": headers}
    if json_body is not None:
        kw["json"] = json_body
    if extensions:
        kw["extensions"] = extensions
    try:
        resp = await _send_with_redirects(client, bucket, method, url, **kw)
        try:
            return await handle(resp), True, None, False
        finally:
            await resp.aclose()
    except Exception as exc:
        if insecure_client is not None and _is_cert_error(exc):
            try:
                resp = await _send_with_redirects(insecure_client, bucket, method, url, **kw)
                try:
                    return await handle(resp), False, None, True
                finally:
                    await resp.aclose()
            except Exception as exc2:
                return None, False, exc2, True
        return None, True, exc, _is_cert_error(exc)


def _capture_record(ip, port, host, path, method, layer_reached, dns_result,
                     http_status, headers, body_snippet, tier, error,
                     cert_valid=True):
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
        "cert_valid": cert_valid,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


async def _probe_get(client, url, user_agent, mcp_scanner, host, bucket, host_header=None,
                     sni=None, insecure_client=None):
    """Bare GET with the Streamable HTTP Accept header. Under the T14 ladder
    this only runs as the fallback on a POST that answered {400,404,405} at
    the same URL (the spec's own inverse-order fallback), or on the legacy
    SSE GET transport for a target that already showed some MCP signal.
    """
    headers = {
        "Accept": mcp_scanner.MCP_ACCEPT,
        "Cache-Control": "no-cache",
        "User-Agent": user_agent,
        "Origin": _origin_for(host_header, host),
        "MCP-Protocol-Version": mcp_scanner.MCP_PROTOCOL_VERSION,
    }
    kw = _req_kwargs(headers, host_header, sni)

    async def handle(resp):
        return await _read_reply(resp)

    result, cert_valid, exc, cert_seen = await _with_stream(
        client, insecure_client, bucket, "GET", url, kw["headers"], None, handle,
        extensions=kw.get("extensions"))
    if result is None:
        return {
            "layer_reached": "tls" if cert_seen else _layer_for_exception(exc),
            "http_status": None, "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__, "cert_valid": cert_valid,
        }

    headers_dict, status, text, _ = result
    lowered = {k.lower(): v for k, v in headers_dict.items()}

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
        "layer_reached": "http", "http_status": status,
        "headers": headers_dict, "body_snippet": text[:config.BODY_SNIPPET_MAX],
        "tier": mcp_scanner.best_tier(signals), "error": None,
        "cert_valid": cert_valid,
    }


async def _probe_post(client, url, user_agent, mcp_scanner, host, bucket, host_header=None,
                      sni=None, insecure_client=None):
    """POST initialize first, per the spec's transport-detection ladder, and
    read the (possibly SSE) reply via a bounded stream read so a reply held
    open past the deadline still yields whatever was read.
    """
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
        "Origin": _origin_for(host_header, host),
        "MCP-Protocol-Version": mcp_scanner.MCP_PROTOCOL_VERSION,
    }
    kw = _req_kwargs(headers, host_header, sni)

    async def handle(resp):
        return await _read_reply(resp, expect_id=init_request["id"])

    result, cert_valid, exc, cert_seen = await _with_stream(
        client, insecure_client, bucket, "POST", url, kw["headers"], init_request, handle,
        extensions=kw.get("extensions"))
    if result is None:
        return {
            "layer_reached": "tls" if cert_seen else _layer_for_exception(exc),
            "http_status": None, "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__, "cert_valid": cert_valid,
        }

    headers_dict, status, text, payload = result
    signals = mcp_scanner.fingerprint_headers(headers_dict)
    if payload is None:
        # Not an SSE match (or a plain application/json reply): parse the
        # whole read body as one JSON document.
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            payload = None
    if isinstance(payload, dict) and payload.get("jsonrpc") == "2.0":
        signals.append(("high", "initialize result" if "result" in payload
                         else "json-rpc 2.0 error to initialize"))

    return {
        "layer_reached": "http", "http_status": status,
        "headers": headers_dict, "body_snippet": text[:config.BODY_SNIPPET_MAX],
        "tier": mcp_scanner.best_tier(signals), "error": None,
        "cert_valid": cert_valid,
    }


# ---- orchestration -------------------------------------------------------

def _capture_key(record):
    return (record["ip"], record["port"], record.get("host"),
            record.get("path"), record.get("method"))


# The MCP spec's own backwards-compatibility section prescribes POST-first,
# with a GET fallback ONLY on one of these three statuses - the inverse of
# the old GET-first ladder. A POST that succeeds, or fails for any other
# reason, needs no GET at all.
_HTTP_FALLBACK_STATUSES = (400, 404, 405)


def _candidate_hosts(scanner, shodan_like):
    """MCP-Scanner's own candidate_hosts() falls back to the bare IP ONLY when
    no real vhost name exists. T15: probe the bare IP as the LAST candidate
    always, even alongside real names - a Host-strict server's own behavior on
    a bare-IP request (e.g. -32000 Invalid Host) is itself attribution
    evidence once it's ranked behind every real name, not just a fallback."""
    names = scanner.candidate_hosts(shodan_like)
    ip = shodan_like["ip_str"]
    if ip in names:
        return names
    return names + [ip]


def _harvest_oauth_path(headers, host):
    """RFC 9728 resource_metadata on a WWW-Authenticate challenge, harvested
    at zero extra requests: re-anchor THIS host on the implied endpoint path
    for this target only (T15). Ignores a resource_metadata naming a
    different host - that's a different target's attribution, not this one's."""
    if not headers:
        return None
    lowered = {k.lower(): v for k, v in headers.items()}
    m = re.search(r'resource_metadata="([^"]+)"', lowered.get("www-authenticate", ""))
    if not m:
        return None
    implied = parse_rfc9728(m.group(1))
    if not implied:
        return None
    implied_host, implied_path = implied
    if implied_host and implied_host != host:
        return None
    return implied_path


async def _probe_path(ip, port, host, host_header, sni, path, scheme, dns_result,
                       client, user_agent, mcp_scanner, bucket, sleep_fn, output_path,
                       existing_by_key, made_request, insecure_client):
    """POST-first, GET-fallback-on-{400,404,405} ladder for one path (T14).
    Returns (post_result, get_result_or_None, made_request)."""
    url = f"{scheme}://{ip}:{port}{path}"  # pinned to the seed IP

    # POST initialize first, per the spec's transport-detection ladder (the
    # inverse of the old GET-first order) - it is the request that actually
    # proves a handshake, so it must never be skipped just because an earlier
    # run (or an earlier path) already saw a high-tier GET.
    post_key = (ip, port, host, path, "POST")
    cached = existing_by_key.get(post_key)
    if cached is None:
        if made_request:
            await sleep_fn(config.PER_HOST_DELAY)
        # bucket is applied per network hop inside _probe_post (via
        # _with_stream/_send_with_redirects), not wrapped here - a redirect
        # follow issues more than one hop for this single logical request.
        post_result = await _probe_post(client, url, user_agent, mcp_scanner,
                                        host, bucket, host_header, sni, insecure_client)
        made_request = True
        record = _capture_record(ip, port, host, path, "POST",
                                  post_result["layer_reached"], dns_result,
                                  post_result["http_status"], post_result["headers"],
                                  post_result["body_snippet"], post_result["tier"],
                                  post_result["error"], post_result["cert_valid"])
        append_jsonl(output_path, record)
        existing_by_key[post_key] = record
    else:
        post_result = cached

    get_result = None
    hard_tcp_fail = post_result["layer_reached"] == "tcp" and post_result["error"]
    # GET fallback ONLY on the three statuses the spec's ladder names - a POST
    # that never reached HTTP won't behave differently on GET either, and a
    # POST that succeeded, hit high tier, or failed some other way needs none.
    if (post_result["tier"] != "high" and not hard_tcp_fail
            and post_result["layer_reached"] == "http"
            and post_result["http_status"] in _HTTP_FALLBACK_STATUSES):
        get_key = (ip, port, host, path, "GET")
        cached = existing_by_key.get(get_key)
        if cached is None:
            await sleep_fn(config.PER_HOST_DELAY)
            get_result = await _probe_get(client, url, user_agent, mcp_scanner,
                                          host, bucket, host_header, sni, insecure_client)
            made_request = True
            record = _capture_record(ip, port, host, path, "GET",
                                      get_result["layer_reached"], dns_result,
                                      get_result["http_status"], get_result["headers"],
                                      get_result["body_snippet"], get_result["tier"],
                                      get_result["error"], get_result["cert_valid"])
            append_jsonl(output_path, record)
            existing_by_key[get_key] = record
        else:
            get_result = cached

    return post_result, get_result, made_request


async def _probe_target(seed, scanner, mcp_scanner, resolver, client, bucket,
                         user_agent, sleep_fn, output_path, existing_by_key, dns_cache,
                         insecure_client=None):
    ip, port = seed["ip"], seed["port"]
    shodan_like = {**seed, "ip_str": ip}
    scheme = urlsplit(scanner.base_url(shodan_like)).scheme
    hosts = _candidate_hosts(scanner, shodan_like)

    for host in hosts:
        is_ip = _is_ip_literal(host)
        # DNS is only the darkness test now — never the connect target. We always
        # connect to the seed IP (where Shodan saw the service) and present the
        # host via Host header + TLS SNI, so a reverse proxy that routes by
        # requested host still answers for the recorded name even after its own
        # DNS has gone NXDOMAIN or been repointed to a new owner. A bare-IP
        # candidate is probed straight against the IP, with no name to resolve.
        dns_result = dns_cache.get((ip, port, host))
        if dns_result is None:
            if is_ip:
                dns_result = {"status": "LITERAL", "a": [host], "aaaa": [],
                              "cname_chain": []}
            else:
                dns_result = await resolve_host(host, resolver, sleep_fn)
            dns_cache[(ip, port, host)] = dns_result

        host_header = None if is_ip else host
        sni = None if is_ip else host

        found_high = False
        hard_tcp_fail = False
        any_signal = False
        made_request = False
        tried = set()
        paths_to_try = list(PRIMARY_PATHS)

        while paths_to_try:
            path = paths_to_try.pop(0)
            if path in tried:
                continue
            tried.add(path)

            post_result, get_result, made_request = await _probe_path(
                ip, port, host, host_header, sni, path, scheme, dns_result,
                client, user_agent, mcp_scanner, bucket, sleep_fn, output_path,
                existing_by_key, made_request, insecure_client)

            if post_result["tier"] == "high" or (get_result and get_result["tier"] == "high"):
                found_high = True
                break

            if post_result["tier"] is not None or (get_result and get_result["tier"] is not None):
                any_signal = True

            # A hard connection failure is IP:port-level, not host- or
            # path-dependent (it fails before any Host/SNI is even sent): the
            # remaining paths AND remaining candidate hosts would fail
            # identically. Stop the whole target instead of burning more dead
            # connects on names that share the same unreachable seed IP.
            if post_result["layer_reached"] == "tcp" and post_result["error"]:
                hard_tcp_fail = True
                break

            # RFC 9728 harvest (T15): zero extra requests - a WWW-Authenticate
            # naming this same host's endpoint path gets probed for this
            # target too, even if it falls outside PRIMARY_PATHS/LEGACY_PATHS.
            for result in (post_result, get_result):
                if result is None:
                    continue
                implied = _harvest_oauth_path(result.get("headers"), host)
                if implied and implied not in tried and implied not in paths_to_try:
                    paths_to_try.append(implied)

        # Legacy-transport branch (T15): only when THIS host already shows an
        # MCP signal on its own primary walk - never on the silent majority,
        # and never inherited from a sibling host of the same target - so a
        # post-T14 re-probe can re-measure whether these three still yield
        # nothing, at a bounded cost. A signal on one name doesn't predict
        # anything about a different name/IP sharing the same target.
        if not found_high and not hard_tcp_fail and any_signal:
            for path in LEGACY_PATHS:
                if path in tried:
                    continue
                tried.add(path)

                post_result, get_result, made_request = await _probe_path(
                    ip, port, host, host_header, sni, path, scheme, dns_result,
                    client, user_agent, mcp_scanner, bucket, sleep_fn, output_path,
                    existing_by_key, made_request, insecure_client)

                if post_result["tier"] == "high" or (get_result and get_result["tier"] == "high"):
                    found_high = True
                    break

        if found_high or hard_tcp_fail:
            break


def run(input_path=None, output_path=None, contact=None, resolver=None,
        client=None, sleep_fn=None, insecure_client=None, reprobe_failures=False):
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
    # Build the DNS cache from ALL prior captures BEFORE any re-probe filtering,
    # so a re-probe reuses the recorded DNS and only re-issues the HTTP requests.
    dns_cache = {
        (r["ip"], r["port"], r["host"]): r["dns"]
        for r in existing_by_key.values() if r.get("path") is not None
    }

    if reprobe_failures:
        # Drop cached HTTP attempts that FAILED to connect (tcp/tls with an error)
        # so they re-run through the now cert-aware probe path. DNS misses and
        # successful http captures are kept — only dead-connection attempts re-fire.
        existing_by_key = {
            k: r for k, r in existing_by_key.items()
            if not (r.get("path") is not None
                    and r.get("layer_reached") in ("tcp", "tls")
                    and r.get("error"))
        }

    resolver = resolver or dns.asyncresolver.Resolver()
    bucket = TokenBucket(config.HTTP_RATE_LIMIT)

    owns_client = client is None
    if owns_client:
        # T15: redirects are chased by _send_with_redirects, not httpx's own
        # follow_redirects (which would issue extra hops from inside a single
        # send() call, bypassing `bucket` for every hop past the first) - a
        # bare "301 to a different vhost" is itself evidence, not noise, and
        # httpx defaults to dropping it.
        client = httpx.AsyncClient(timeout=config.HTTP_TIMEOUT)
        # A second, non-verifying client used ONLY to grade a host that failed the
        # verifying request with a cert error — so a live server behind an expired/
        # self-signed cert is captured as alive-with-bad-cert, not a dead connection.
        if insecure_client is None:
            insecure_client = httpx.AsyncClient(timeout=config.HTTP_TIMEOUT, verify=False)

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
                                     existing_by_key, dns_cache, insecure_client)
            except Exception:
                logger.exception("probe failed for %s:%s",
                                 seed.get("ip"), seed.get("port"))

    async def _main():
        try:
            await asyncio.gather(*(_one(s) for s in seed_records))
        finally:
            if owns_client:
                await client.aclose()
                if insecure_client is not None:
                    await insecure_client.aclose()

    asyncio.run(_main())
