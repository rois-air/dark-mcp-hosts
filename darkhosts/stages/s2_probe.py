"""Stage 2: MCP probe with full raw capture (the MCP-Scanner seam).

Owns the DNS + HTTP walk; imports only MCP-Scanner's pure grading logic
(fingerprint_headers/best_tier/parse_sse_json), because MCP-Scanner's own
HTTP layer strips raw headers/bodies and drops misses - this stage needs the
full raw exchange, including every miss, so interpretation can re-run later
with zero network.

Footprint shape: walk one target's path ladder and stop the moment a
high-tier capture is found (mirrors MCP-Scanner's own early-exit - no point
hammering a host once it's proven alive). A target that never lights up gets
the full walk, because a confident dark verdict needs the misses on record.

02_captures.jsonl is an EARLY-EXIT WALK, not a path x target grid: a missing
capture for some path is not evidence that path was absent, only that the
walk stopped (on a high-tier hit or a hard TCP failure) before reaching it.
Post-T33 this is exhaustive over registry-supplied paths (extra_paths) but
still early-exit over the PRIMARY_PATHS/LEGACY_PATHS defaults - see _walk_paths.
Measured consequence: on snapshot 2026-08-17-registry-scrape-9764 only 4,168
of 9,764 targets carry a '/' capture at all; a Censys/registry overlap
analysis that assumed otherwise found 4,884 of 9,762 registry names missing a
'/' capture and had to re-probe root separately. Any secondary analysis over
this file inherits the same bias - e.g. stage 4's representative-body
selection, where 9 of 43 review rows were judged on a body captured at
/api/mcp and 2 at /messages, not '/'.

Per-path ladder (T14): POST initialize first - the request that actually
proves a handshake - falling back to a GET at the same URL only on
{400,404,405}, per the spec's own backwards-compatibility section. A
high-tier GET no longer short-circuits the POST: the two are independent
pieces of evidence and both get recorded.

Path list (T15): PRIMARY_PATHS is trimmed to the measured-yield order;
LEGACY_PATHS only runs once a signal was already seen on this target's
primary walk. A WWW-Authenticate RFC 9728 hint harvested mid-walk gets
probed for that target only. Redirects are chased ourselves, hop by hop
through the rate bucket (see _send_with_redirects) rather than via httpx's
own follow_redirects.

Modern-era probe (T18): the 2026-07-28 protocol revision removed the
initialize handshake, protocol-level sessions and the GET/SSE stream, so the
legacy ladder above is structurally blind to a compliant modern server. The
revision is stateless, so there is nothing to initiate and no reason for the
probe to be a trick: _probe_modern makes the legitimate first request,
`server/discover` at config.MCP_LATEST_REVISION with a complete `_meta`
envelope and no Origin header. Both a 200 DiscoverResult and the revision's
mandated JSON-RPC rejections are definitive MCP evidence and skip the legacy
ladder for that path entirely; anything else (a plain miss, or a body not
recognised as either) falls through to the legacy ladder unchanged. It runs on
every path, ungated: validated against a real implementation of the revision,
and the ladder cannot see such a server without it.

Origin (T22 + T18): the legacy POST/GET probes send an Origin deliberately, to
surface CORS-visible MCP hints a no-Origin crawl cannot see (_origin_for), and
a server with DNS-rebinding protection rejects every Origin with a bare 403
that carries no MCP evidence at all. Both are handled rather than traded off -
see _origin_rejected, which re-sends that one request without the header.

Per-host serialization: a target is an (authority, port) pair, so target
identity says NOTHING about how many machines the run is aimed at. The
Censys seed crosses every DNS name on a host with every matched service, so
one address can back thousands of targets (measured: 46.62.235.178 backs
2,000 - 100 authorities x 20 ports; the top 10 addresses back 23% of the
18,838-target seed). A global fan-out bound alone would then put up to
PROBE_CONCURRENCY simultaneous requests on ONE third-party machine, which
the project's "at most one concurrent request per host" rule forbids.
_HostGate closes that: every path walk holds a per-server lock - keyed
(address, authority) - for its whole duration, under a per-address semaphore
of config.LANE_WIDTH permits, so one server is never touched concurrently and
one address is never touched more than LANE_WIDTH-wide, while distinct
addresses still run PROBE_CONCURRENCY-wide. See _HostGate for the ordering of
the three and _host_key for what "one address" resolves to.

Target identity (T16): a "target" is one authority (a name, or a bare IP
when no usable name exists) at one port - see darkhosts.adapters. Host
header and TLS SNI are the authority; connect_ips is a FALLBACK list of
addresses historically seen serving that name, tried in order and advanced
past only on a hard TCP failure (a different real IP says nothing about the
next one - unlike the old per-name candidate list, where every candidate
shared one pinned IP and a hard failure there really did doom the rest). A
name-only target (empty connect_ips, e.g. from crt.sh/the registry) has no
recorded IP to pin to at all: the request URL uses the name directly and
httpx resolves it like any normal client. DNS resolution is *always* run
against the authority regardless of connect_ips - it is the darkness
signal, never the connect target - except for an ip-kind target, which has
no name to resolve.

Scheme (T26): _scheme_for_port's allowlist is a STARTING GUESS, not the final
word - MCP servers pick arbitrary ports, so a TLS service on an unlisted one
used to be probed over plain http forever, reading nginx's own "plain HTTP
request was sent to HTTPS port" 400 as a dead/non-MCP miss. Each target's
first request self-corrects: _looks_like_https_required recognises that exact
diagnostic and flips scheme_state for the rest of the walk, bounding the cost
to at most one wasted connection and paying nothing at all when the guess was
already right.
"""
import asyncio
import contextlib
import contextvars
import ipaddress
import json
import logging
import re
from datetime import datetime, timezone

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from .. import config
from ..mcp_scanner_bridge import load as _load_mcp_scanner
from ..util_io import append_jsonl, read_jsonl, read_stage
from ..util_net import TokenBucket, make_resolver
from .s3_classify import MODERN_ERROR_CODES_BY_STATUS, parse_rfc9728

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
# redirect-follow). Only walked when this target already shows an MCP signal
# (any non-null tier from the primary walk), so a real re-probe can re-measure
# whether they yield anything now, without paying the cost on the silent
# majority that shows nothing at all.
LEGACY_PATHS = ['/sse', '/mcp/stream', '/v1/mcp']


def _scheme_for_port(port):
    """A STARTING GUESS only (T26) - MCP servers pick arbitrary ports, so this
    allowlist cannot be the final word on scheme. `_probe_target` seeds a
    per-target scheme_state with this guess and _probe_path self-corrects it
    from the first request's own response (see _looks_like_https_required);
    nothing downstream trusts this function alone."""
    return "https" if port in (443, 8443, 8444, 9443) else "http"


# T26: the exact diagnostic nginx (and nothing else) sends when a plain-HTTP
# request lands on a TLS listener - a scheme problem, never an MCP signal.
_HTTPS_REQUIRED_MARKER = "The plain HTTP request was sent to HTTPS port"


def _looks_like_https_required(result):
    """True iff `result` is that exact nginx diagnostic, meaning the guessed
    scheme was wrong and every request on this target should retry as https."""
    if result is None or result.get("http_status") != 400:
        return False
    return _HTTPS_REQUIRED_MARKER in (result.get("body_snippet") or "")


# T35: the mirror image. A plain-HTTP server handed a TLS ClientHello answers
# in cleartext, and OpenSSL reads that plaintext where a ServerHello belongs.
# Verified locally (python http.server + httpx.get("https://...")): raises
# httpx.ConnectError <- ssl.SSLError "[SSL: WRONG_VERSION_NUMBER]".
#
# Deliberately ONE marker, matching the precedent set by _HTTPS_REQUIRED_MARKER:
# other OpenSSL alerts (UNEXPECTED_MESSAGE, record layer failure) can also come
# from a genuinely broken TLS peer, and guessing "not TLS" from those would turn
# a real https server with a negotiation problem into a plaintext re-probe.
# Narrow and confirmed beats wide and plausible.
_HTTP_REQUIRED_MARKERS = ("wrong version number",)


def _error_detail(exc):
    """The first non-empty message in exc's cause/context chain, truncated.

    Captures used to store `type(exc).__name__` alone, which collapses
    "[SSL: WRONG_VERSION_NUMBER]" (the server speaks no TLS) and
    "[SSL: CERTIFICATE_VERIFY_FAILED]" (the server speaks TLS badly) into one
    indistinguishable 'ConnectError'. They call for opposite responses, so the
    message is the evidence, not decoration.
    """
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        msg = str(cur).strip()
        if msg:
            return msg[:200]
        cur = cur.__cause__ or cur.__context__
    return None


def _says_not_tls(exc):
    """True if this exception is OpenSSL reporting that the peer sent no TLS."""
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        msg = str(cur).lower()
        if any(m in msg for m in _HTTP_REQUIRED_MARKERS):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _looks_like_http_required(result):
    """True iff `result` failed the way a plain-HTTP server fails a TLS
    handshake - so the https guess was wrong and this target wants http."""
    if result is None or not result.get("error"):
        return False
    detail = (result.get("error_detail") or "").lower()
    return any(m in detail for m in _HTTP_REQUIRED_MARKERS)


def _corrected_scheme(result, current):
    """The scheme this target should have been probed at, or None if the guess
    looks right.

    The port allowlist in _scheme_for_port is a guess and MCP servers pick
    arbitrary ports, so the correction has to run both ways. It stays a guess +
    one correction rather than "https first, fall back": measured on the seeds
    on disk, 6,370 of 12,740 web-arm targets and 13,379 of 18,085 host-arm
    targets currently guess http, and https-first would buy each of them a
    failed TLS handshake - ~19,750 wasted round trips (many of them timeouts,
    not resets) to rescue the 393 targets the guess actually gets wrong.
    """
    if current == "http" and _looks_like_https_required(result):
        return "https"
    if current == "https" and _looks_like_http_required(result):
        return "http"
    return None


def _req_kwargs(headers, host_header, sni):
    """Pin the request to a chosen address while presenting the recorded
    hostname: a Host header for HTTP vhost routing and a TLS SNI (via
    httpx's sni_hostname extension, which also targets cert verification at
    the name) so the server serves that vhost's cert. An ip-kind target (or
    a name-only target with no recorded address) passes both as None.
    """
    h = dict(headers)
    if host_header:
        h["Host"] = host_header
    kw = {"headers": h}
    if sni:
        kw["extensions"] = {"sni_hostname": sni}
    return kw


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
    # T35: WRONG_VERSION_NUMBER arrives as an ssl.SSLError, so the "ssl" in name
    # test below used to claim it as a cert failure. It is the opposite finding:
    # the peer presented no certificate because it presented no TLS. Calling it
    # a cert error graded every plain-HTTP server on an https-guessed port as
    # "up, untrusted cert" and spent a second request on the non-verifying
    # client to learn the same nothing.
    if _says_not_tls(exc):
        return False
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
    # T35: same reason - the connection reached TCP and the peer answered, it
    # just answered in cleartext. "tls" would assert a TLS layer that never
    # existed, and _corrected_scheme is what acts on this record anyway.
    if _says_not_tls(exc):
        return "tcp"
    name = type(exc).__name__.lower()
    if "ssl" in name or "tls" in name or "cert" in name:
        return "tls"
    return "tcp"


def _origin_for(host_header, authority):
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
    return f"https://{host_header or authority}"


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


# Per-target redirect-vetting context (resolver, sleep_fn, sink list), set in
# _probe_target. A ContextVar rather than a threaded argument so the vetting
# reaches the bottom of the probe stack (7 functions deep) without widening
# every signature; asyncio copies the context per gathered task, so concurrent
# targets never share a sink. Default None: a caller that never set it (e.g. a
# direct unit call) still gets the IP-literal SSRF check, just no DNS-based one.
_REDIRECT_CTX = contextvars.ContextVar("redirect_ctx", default=None)


def _ip_is_internal(ip_str):
    """True for any address a public census probe must never be redirected to:
    loopback, RFC1918/ULA private, link-local (incl. 169.254.169.254 cloud
    metadata), reserved, multicast, unspecified."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


async def _vet_redirect_target(host, resolver, sleep_fn):
    """Vet a CROSS-host redirect target before following it. T15 turned on
    redirect-following, which opened two holes a seed target never had:
      - SSRF: a census host could redirect the probe at an internal address.
      - a live host redirecting to a *dangling* host (NXDOMAIN / no records) -
        exactly a takeover candidate - that the pipeline would otherwise never
        classify, since only the seed authority is darkness-checked.
    Returns ('follow', None) | ('block_ssrf', reason) | ('dangling', dns_result).
    """
    try:
        ipaddress.ip_address(host)  # IP-literal target: no DNS, just the range check
        return ("block_ssrf", "internal-ip") if _ip_is_internal(host) else ("follow", None)
    except ValueError:
        pass
    if resolver is None:
        return ("follow", None)  # no resolver wired: fall back to prior behaviour
    dns_result = await resolve_host(host, resolver, sleep_fn)
    if not dns_result["a"] and not dns_result["aaaa"]:
        return ("dangling", dns_result)  # dead anyway; stop and hand up for classification
    if any(_ip_is_internal(ip) for ip in dns_result["a"] + dns_result["aaaa"]):
        return ("block_ssrf", "resolves-internal")
    return ("follow", None)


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

    A cross-host hop is vetted first (see _vet_redirect_target): an SSRF or
    dangling target is NOT followed - the redirect (3xx) response itself is
    returned as this target's capture, and the reason is pushed onto the
    context sink for _probe_target to act on.
    """
    ctx = _REDIRECT_CTX.get()
    request = client.build_request(method, url, **kw)
    hop = 0
    while True:
        async with bucket:
            resp = await client.send(request, stream=True, follow_redirects=False)
        if not resp.has_redirect_location or hop >= config.MAX_REDIRECTS:
            return resp
        nxt = resp.next_request
        if nxt.url.host != request.url.host:  # cross-host: vet before following
            resolver = ctx[0] if ctx else None
            sleep_fn = ctx[1] if ctx else asyncio.sleep
            verdict, info = await _vet_redirect_target(nxt.url.host, resolver, sleep_fn)
            if verdict != "follow":
                if ctx is not None:
                    ctx[2].append({"host": nxt.url.host, "port": nxt.url.port,
                                   "verdict": verdict, "dns_result": info,
                                   "from_url": str(request.url)})
                return resp  # do not follow; the 3xx is this target's recorded response
        await resp.aclose()
        request = nxt
        hop += 1


# 403 bodies that name the Origin *header* specifically. Deliberately narrow:
# CDN and reverse-proxy error pages say "origin" constantly ("the origin web
# server is unreachable"), and matching the bare word would spend a retry on
# every CDN 403 in the census. These two cover both SDK families that implement
# DNS-rebinding protection - python-sdk's TransportSecurityMiddleware and the
# TS SDK's StreamableHTTPServerTransport both answer "Invalid Origin header".
_ORIGIN_REJECTION_MARKERS = ("invalid origin", "origin header", "disallowed origin",
                             "origin not allowed")


def _origin_rejected(headers, result):
    """True iff we sent an Origin and got back a 403 that names that header.

    An MCP server with DNS-rebinding protection and no configured allow-list
    rejects EVERY Origin with a flat `403 Invalid Origin header`, before any
    protocol logic runs at all (measured against the 2026-07-28 testbed at
    mcp-research/experiments/mcp-fingerprints/testmcp-2026, on both eras). That
    reply carries no MCP token and matches no WAF/CDN signature, so a live MCP
    server classifies NOT_MCP_UNVERIFIED - made invisible by a header we send on
    purpose. Retrying once without it keeps _origin_for's CORS-visible hint
    (which needs the header) AND still reaches those servers, so the two are no
    longer a trade-off.
    """
    if result is None or not any(k.lower() == "origin" for k in headers):
        return False
    _, status, text, _ = result
    if status != 403:
        return False
    body = (text or "").lower()
    return any(marker in body for marker in _ORIGIN_REJECTION_MARKERS)


# _with_stream's except clause classifies NETWORK outcomes, and these are never
# network outcomes - they mean our own code is broken. Swallowing one records
# the target as unreachable, which is indistinguishable from a genuinely dead
# host and quietly deletes MCP evidence: exactly the direction that inflates a
# "once served MCP, now absent" reading. It cannot fabricate a takeover verdict
# (darkness is decided from the DNS dict alone, see s3_classify.host_dark_reason)
# but it can bias the census toward its own thesis, invisibly. Adding
# final_host/final_path is what surfaced this: three test doubles lacked
# resp.url, and the AttributeError read as "host unreachable" instead of "the
# probe is broken". Crash loudly instead.
_OUR_BUG = (AttributeError, TypeError, NameError)


async def _with_stream(client, insecure_client, bucket, method, url, headers,
                       json_body, handle, extensions=None):
    """Open a streamed request (chasing redirects, see _send_with_redirects) and
    run `handle(resp)`, retrying once with the non-verifying client on a
    TLS-cert error (a cert failure means the host is up, just untrusted).
    Returns (handle_result, cert_valid, exc, cert_seen, final_url); handle_result
    is None on a hard failure. `final_url` is where the redirect chain actually
    ended (None if no response was obtained) - the caller records it so a
    followed hop can't credit the requested path with content served elsewhere.

    One further bounded retry, same shape as the cert one: if the reply is an
    Origin rejection (see _origin_rejected) the request is re-sent once with the
    Origin header dropped, and THAT reply is what gets returned and recorded.
    At most one extra hop, still through `bucket`; the discarded 403 carried no
    MCP evidence by construction, which is the whole reason to retry.
    """
    kw = {"headers": headers}
    if json_body is not None:
        kw["json"] = json_body
    if extensions:
        kw["extensions"] = extensions

    async def attempt(send_headers):
        kw_attempt = dict(kw, headers=send_headers)
        try:
            resp = await _send_with_redirects(client, bucket, method, url, **kw_attempt)
            try:
                return await handle(resp), True, None, False, resp.url
            finally:
                await resp.aclose()
        except _OUR_BUG:
            raise
        except Exception as exc:
            if insecure_client is not None and _is_cert_error(exc):
                try:
                    resp = await _send_with_redirects(insecure_client, bucket, method, url,
                                                      **kw_attempt)
                    try:
                        return await handle(resp), False, None, True, resp.url
                    finally:
                        await resp.aclose()
                except _OUR_BUG:
                    raise
                except Exception as exc2:
                    return None, False, exc2, True, None
            return None, True, exc, _is_cert_error(exc), None

    out = await attempt(headers)
    if _origin_rejected(headers, out[0]):
        out = await attempt({k: v for k, v in headers.items() if k.lower() != "origin"})
    return out


def _capture_record(target_id, ip, port, host, path, method, layer_reached, dns_result,
                     http_status, headers, body_snippet, tier, error,
                     cert_valid=True, final_host=None, final_path=None, scheme=None,
                     error_detail=None):
    """`path`/`host` are what was ASKED FOR; `final_path`/`final_host` are where
    the redirect chain ended. They differ whenever a hop was followed, and a
    followed hop leaves no 3xx behind - so without these two fields a path is
    silently credited with another path's (or another host's) content, and any
    per-path yield measurement built on that is wrong. None when the request
    never reached HTTP at all.

    `scheme` (T26) is the scheme this exact request used - recorded so a
    resumed run can re-derive scheme_state from a cached record instead of
    trusting a fresh in-memory guess, which would otherwise re-issue the
    remaining ladder at the wrong (uncorrected) scheme. None for captures with
    no scheme of their own (e.g. the dns-layer REDIRECT record).
    """
    return {
        "target_id": target_id,
        "ip": ip,
        "port": port,
        "host": host,
        "path": path,
        "final_host": final_host,
        "final_path": final_path,
        "method": method,
        "layer_reached": layer_reached,
        "dns": dns_result,
        "http_status": http_status,
        "headers": headers,
        "body_snippet": body_snippet,
        "tier": tier,
        "error": error,
        "error_detail": error_detail,
        "cert_valid": cert_valid,
        "scheme": scheme,
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def _final_fields(final_url):
    """Where the redirect chain ended, as capture fields. (None, None) when no
    response was obtained at all - there is no location to report."""
    if final_url is None:
        return {"final_host": None, "final_path": None}
    return {"final_host": final_url.host, "final_path": final_url.path}
async def _probe_get(client, url, user_agent, mcp_scanner, authority, bucket, host_header=None,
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
        "Origin": _origin_for(host_header, authority),
        "MCP-Protocol-Version": config.MCP_OFFER_VERSION,
    }
    kw = _req_kwargs(headers, host_header, sni)

    async def handle(resp):
        return await _read_reply(resp)

    result, cert_valid, exc, cert_seen, final_url = await _with_stream(
        client, insecure_client, bucket, "GET", url, kw["headers"], None, handle,
        extensions=kw.get("extensions"))
    if result is None:
        return {
            "layer_reached": "tls" if cert_seen else _layer_for_exception(exc),
            "http_status": None, "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__, "error_detail": _error_detail(exc),
            "cert_valid": cert_valid, **_final_fields(final_url),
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
        "cert_valid": cert_valid, **_final_fields(final_url),
    }


async def probe_wellknown(client, url, user_agent, bucket, host_header=None, sni=None,
                          insecure_client=None):
    """A bare GET at an RFC 9728 well-known discovery document (T17 stage
    2b): still the MCP probe's own lane and primitives (throttled, contact-
    UA'd, redirect-chased, cert-fallback) - just aimed at attribution rather
    than the endpoint itself, so it never grades a tier of its own.
    """
    headers = {"User-Agent": user_agent, "Accept": "application/json"}
    kw = _req_kwargs(headers, host_header, sni)

    async def handle(resp):
        return await _read_reply(resp)

    result, cert_valid, exc, cert_seen, final_url = await _with_stream(
        client, insecure_client, bucket, "GET", url, kw["headers"], None, handle,
        extensions=kw.get("extensions"))
    if result is None:
        return {
            "layer_reached": "tls" if cert_seen else _layer_for_exception(exc),
            "http_status": None, "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__, "error_detail": _error_detail(exc),
            "cert_valid": cert_valid, **_final_fields(final_url),
        }

    headers_dict, status, text, _ = result
    return {
        "layer_reached": "http", "http_status": status,
        "headers": headers_dict, "body_snippet": text[:config.BODY_SNIPPET_MAX],
        "tier": None, "error": None, "cert_valid": cert_valid, **_final_fields(final_url),
    }


async def _probe_post(client, url, user_agent, mcp_scanner, authority, bucket, host_header=None,
                      sni=None, insecure_client=None):
    """POST initialize first, per the spec's transport-detection ladder, and
    read the (possibly SSE) reply via a bounded stream read so a reply held
    open past the deadline still yields whatever was read.
    """
    init_request = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": config.MCP_OFFER_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "dark-mcp-hosts", "version": "1.0"},
        },
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": mcp_scanner.MCP_ACCEPT,
        "User-Agent": user_agent,
        "Origin": _origin_for(host_header, authority),
        "MCP-Protocol-Version": config.MCP_OFFER_VERSION,
    }
    kw = _req_kwargs(headers, host_header, sni)

    async def handle(resp):
        return await _read_reply(resp, expect_id=init_request["id"])

    result, cert_valid, exc, cert_seen, final_url = await _with_stream(
        client, insecure_client, bucket, "POST", url, kw["headers"], init_request, handle,
        extensions=kw.get("extensions"))
    if result is None:
        return {
            "layer_reached": "tls" if cert_seen else _layer_for_exception(exc),
            "http_status": None, "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__, "error_detail": _error_detail(exc),
            "cert_valid": cert_valid, **_final_fields(final_url),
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
        "cert_valid": cert_valid, **_final_fields(final_url),
    }


_MODERN_METHOD = "MODERN"


def _modern_error(status, payload):
    """True iff (status, payload) is one of the modern-era (T18) mandated
    JSON-RPC failure bodies - positive MCP evidence, never a path miss. Codes
    live in s3_classify.MODERN_ERROR_CODES_BY_STATUS, the single source of
    truth shared with the classifier."""
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return False
    error = payload.get("error")
    if not isinstance(error, dict):
        return False
    return error.get("code") in MODERN_ERROR_CODES_BY_STATUS.get(status, ())


def _modern_discover_result(payload):
    """The DiscoverResult of a successful modern-era `server/discover`, or None.

    The era discriminator is `resultType`: Result.required == ["resultType"] in
    2026-07-28 and in no earlier revision. `supportedVersions` and
    `_meta["io.modelcontextprotocol/serverInfo"]` are the other two shapes
    unique to a DiscoverResult - any one of them is enough, and those same three
    keys are what s3_classify.capture_evidence tags MODERN_DISCOVER on.
    """
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return None
    result = payload.get("result")
    if not isinstance(result, dict):
        return None
    meta = result.get("_meta")
    if ("supportedVersions" in result or "resultType" in result
            or (isinstance(meta, dict) and "io.modelcontextprotocol/serverInfo" in meta)):
        return result
    return None


async def _probe_modern(client, url, user_agent, authority, bucket, host_header=None,
                        sni=None, insecure_client=None):
    """T18 existence probe for the 2026-07-28 revision, which removed
    initialize/sessions/GET+SSE.

    There is no handshake to initiate in this revision - it is stateless, every
    request carries its own envelope - so the probe is not a trick, it is the
    legitimate first request: `server/discover`. That is the only method a
    server MUST implement, it exists precisely to report supported versions,
    capabilities and identity before anything else is sent, and it lists
    nothing, calls nothing and mutates nothing. It varies exactly ONE axis (a
    real, supported version), so every outcome is interpretable:

      200 + result.{resultType,supportedVersions,_meta.serverInfo}
                       -> a live 2026-07-28-era server, its versions in hand
      400 + -32022     -> modern-era server on other revisions (data.supported)
      400 + -32020     -> modern-era server, our headers are wrong
      400 + -32021     -> modern-era server demanding a client capability
      404 + -32601     -> an MCP server, but not compliant with this revision
      anything else    -> falls through to the legacy ladder unchanged

    `params._meta` MUST carry BOTH io.modelcontextprotocol/protocolVersion and
    io.modelcontextprotocol/clientCapabilities (RequestMetaObject.required in
    the normative schema); omitting the latter is measured to draw a -32602
    *before* the version is ever examined, which is what made the old
    impossible-version trick have literally zero discriminating power - the
    trick and its own control returned byte-identical errors. clientInfo is a
    SHOULD and is honest identification, so it rides along.

    NO Origin header, deliberately, and unlike every other probe in this
    module: a 2026-07-28 server with DNS-rebinding protection and no configured
    allow-list answers `403 Invalid Origin header` before any protocol logic
    runs at all. This probe has no CORS hint to gain by sending one - it asks
    the server to name itself outright - so it simply never pays that cost,
    while the legacy POST/GET probes send Origin for the CORS signal and lean on
    _origin_rejected's retry to survive the same 403.

    Validated end to end against a live implementation of the revision (the
    testbed is named on config's T18 note, above MAX_REDIRECTS). Never lists and
    never calls a tool.
    """
    version = config.MCP_LATEST_REVISION
    method = "server/discover"
    request = {
        "jsonrpc": "2.0", "id": 1, "method": method,
        "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {
                "name": "dark-mcp-hosts", "version": "1.0"},
        }},
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": user_agent,
        "MCP-Protocol-Version": version,
        "Mcp-Method": method,
    }
    kw = _req_kwargs(headers, host_header, sni)

    async def handle(resp):
        return await _read_reply(resp, expect_id=request["id"])

    result, cert_valid, exc, cert_seen, final_url = await _with_stream(
        client, insecure_client, bucket, "POST", url, kw["headers"], request, handle,
        extensions=kw.get("extensions"))
    if result is None:
        return {
            "layer_reached": "tls" if cert_seen else _layer_for_exception(exc),
            "http_status": None, "headers": {}, "body_snippet": "", "tier": None,
            "error": type(exc).__name__, "error_detail": _error_detail(exc),
            "cert_valid": cert_valid, **_final_fields(final_url),
            "modern_evidence": False, "supported_versions": None,
        }

    headers_dict, status, text, payload = result
    if payload is None:
        try:
            payload = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            payload = None

    # Both outcomes are modern evidence: the success shape is the STRONGER of
    # the two (an unauthenticated, callable server that named its own versions),
    # the mandated errors remain proof for servers that reject us.
    discover = _modern_discover_result(payload)
    modern_evidence = discover is not None or _modern_error(status, payload)
    supported_versions = None
    if discover is not None:
        supported = discover.get("supportedVersions")
        if isinstance(supported, list) and supported:
            supported_versions = supported
    elif modern_evidence:
        data = payload.get("error", {}).get("data")
        if isinstance(data, dict):
            supported_versions = data.get("supported")

    return {
        "layer_reached": "http", "http_status": status,
        "headers": headers_dict, "body_snippet": text[:config.BODY_SNIPPET_MAX],
        "tier": "high" if modern_evidence else None, "error": None,
        "cert_valid": cert_valid, **_final_fields(final_url), "modern_evidence": modern_evidence,
        "supported_versions": supported_versions,
    }


# ---- orchestration -------------------------------------------------------

def _host_key(connect, authority, dns_result):
    """The single machine a path walk is about to put load on - the unit the
    "at most one concurrent request per host" rule is written against.

    Derived from the address actually DIALLED, never from target identity:
    (authority, port) is the identity of a *service record*, and the Censys
    seed emits thousands of those per machine. Port is deliberately NOT part
    of the key either - 20 ports on one box is still one box.

    Three shapes, in order:
      - a connect_ips entry (`connect`): that literal address IS the dial
        target, so it is the key. Every Censys name-target carries one, which
        is the case this whole mechanism exists for: 100 authorities x 20
        ports sharing an IP collapse to one key, hence one lane.
      - no connect_ips: the lowest address the authority resolved to. An
        ip-kind target lands here too and keys on itself, since _probe_target
        synthesizes its dns_result as {"a": [authority]}. min() rather than
        first() so round-robin answers that merely differ in ORDER still
        share a key.
      - nothing resolved: the authority name. Nothing will connect anyway, so
        the lane is academic; distinct dead names simply stay distinct.

    What this does NOT group: two name-only targets (crt.sh / the registry,
    empty connect_ips) that share a machine but publish disjoint address sets
    - a CDN name pair, or one name answering [A, B] and another [B]. They get
    separate lanes and can be probed concurrently. The pre-DNS half of the
    fix has no cure for that; the post-DNS half only sees the answer this
    target got. Accepted because those two sources are name-per-host by
    construction (no service fan-out), so they cannot pile thousands of
    targets on one machine the way the Censys cross-product does.
    """
    if connect:
        return connect
    addresses = (dns_result.get("a") or []) + (dns_result.get("aaaa") or [])
    return min(addresses) if addresses else authority


class _HostGate:
    """The three throttles stage 2 runs under, acquired in ONE fixed order.

      1. a per-SERVER asyncio.Lock, keyed (address, authority), created on
         demand and held for a whole path walk - the "at most one concurrent
         request per host" rule;
      2. a per-ADDRESS semaphore of config.LANE_WIDTH permits - the ceiling on
         what one address sees no matter how many names sit behind it;
      3. the global PROBE_CONCURRENCY semaphore - overall fan-out.

    Why the lock is not on the address alone (what it used to be): _host_key
    resolves a name to the address dialled, on the reasoning that "20 ports on
    one box is still one box". True for a box, false for a shared frontend.
    Measured on the web-property arm, 1,855 distinct hostnames dial
    142.250.75.147 and 1,295 dial 188.114.96.7; four such addresses carried 40%
    of the run, so 40% of the work ran single-file against endpoints that were
    never one server. Resource 1 keeps the real guarantee - a given server is
    still touched once at a time - and resource 2 keeps the protection the
    address key was reaching for, now with an explicit, tunable width instead
    of an accidental one. LANE_WIDTH = 1 reproduces the old behaviour exactly.

    Order matters and is the whole design. Taking the global semaphore FIRST
    (what run() used to do, one level up) lets 2,000 targets that share an
    address fill all 25 slots and then queue on each other's lock: 24 slots
    parked, one request in flight, unrelated hosts starved behind a single slow
    machine. Taking the lock first means a target waiting its turn on a busy
    host holds nothing, so the semaphore only ever admits work that can
    actually proceed. The lane sits between them for the same reason: it is the
    narrower resource, so it must be acquired before the wider one.

    That ordering is also why nothing can wedge: lock -> lane -> semaphore is a
    total order over the three resource classes, so no hold-and-wait cycle
    exists. A holder always waits on nothing further down, so it finishes and
    releases all three; the semaphore drains on its own. `fanout()` is the
    global semaphore alone, for pre-walk work (DNS) that must be bounded but is
    aimed at a resolver, not at the target host - it must never be taken while
    a host lock is held.

    Locks and lanes are kept, not reaped: one entry per distinct server and per
    distinct address, ~18k at Censys seed scale, which is far cheaper than
    getting refcounted teardown right under concurrent acquisition.
    """

    def __init__(self, concurrency, lane_width=None):
        self._sem = asyncio.Semaphore(concurrency)
        self._width = config.LANE_WIDTH if lane_width is None else lane_width
        self._locks = {}
        self._lanes = {}

    @staticmethod
    def _get(store, key, make):
        # No await between the miss and the insert, so two tasks racing for
        # the same new key cannot each build their own.
        item = store.get(key)
        if item is None:
            item = store[key] = make()
        return item

    @contextlib.asynccontextmanager
    async def hold(self, key, authority):
        """Exclusive use of one server, a slot on its address, and a global
        fan-out slot."""
        async with self._get(self._locks, (key, authority), asyncio.Lock):
            async with self._get(self._lanes, key,
                                 lambda: asyncio.Semaphore(self._width)):
                async with self._sem:
                    yield

    @contextlib.asynccontextmanager
    async def fanout(self):
        """A global fan-out slot only - for work that is not aimed at the
        target host. Never call this while holding a host lock."""
        async with self._sem:
            yield


def _capture_key(record):
    """Old captures (pre-T16) have no target_id: synthesize one from host (or
    ip, for the rare dns-only-miss shape) so a resume run dedupes against
    them by the same identity the reader will later regroup them under -
    never touch the file itself, it's append-only and sacred."""
    if "target_id" in record:
        return (record["target_id"], record.get("ip"), record.get("path"), record.get("method"))
    return (record["ip"], record["port"], record.get("host"),
            record.get("path"), record.get("method"))


# The MCP spec's own backwards-compatibility section prescribes POST-first,
# with a GET fallback ONLY on one of these three statuses - the inverse of
# the old GET-first ladder. A POST that succeeds, or fails for any other
# reason, needs no GET at all.
_HTTP_FALLBACK_STATUSES = (400, 404, 405)


def _harvest_oauth_path(headers, authority):
    """RFC 9728 resource_metadata on a WWW-Authenticate challenge, harvested
    at zero extra requests: re-anchor this target on the implied endpoint
    path, for this target only (T15). Ignores a resource_metadata naming a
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
    if implied_host and implied_host != authority:
        return None
    return implied_path


async def _record_modern_probe(client, url, user_agent, authority, bucket, host_header, sni,
                                insecure_client, target_id, connect, port, path, dns_result,
                                output_path, existing_by_key, modern_key, scheme):
    modern_result = await _probe_modern(client, url, user_agent, authority, bucket,
                                        host_header, sni, insecure_client)
    record = _capture_record(target_id, connect, port, authority, path, _MODERN_METHOD,
                              modern_result["layer_reached"], dns_result,
                              modern_result["http_status"], modern_result["headers"],
                              modern_result["body_snippet"], modern_result["tier"],
                              modern_result["error"], modern_result["cert_valid"],
                              modern_result.get("final_host"),
                              modern_result.get("final_path"), scheme,
                              modern_result.get("error_detail"))
    if modern_result["supported_versions"] is not None:
        record["supported_versions"] = modern_result["supported_versions"]
    append_jsonl(output_path, record)
    existing_by_key[modern_key] = record
    return modern_result


async def _probe_path(target_id, connect, authority, port, host_header, sni, path, scheme_state,
                       dns_result, client, user_agent, mcp_scanner, bucket, sleep_fn,
                       output_path, existing_by_key, made_request, insecure_client):
    """POST-first, GET-fallback-on-{400,404,405} ladder for one path (T14),
    preceded by the modern-era existence probe when enabled (T18).
    Returns (post_result, get_result_or_None, made_request)."""
    address = connect if connect is not None else authority

    def url():
        return f"{scheme_state['scheme']}://{address}:{port}{path}"

    # T18: modern probe first, unconditionally. A recognised modern-era reply -
    # a server/discover success or one of the revision's mandated JSON-RPC
    # errors - is definitive proof and skips the legacy ladder below entirely
    # for this path; anything else, including a plain miss, falls through to the
    # unchanged legacy ladder.
    modern_key = (target_id, connect, path, _MODERN_METHOD)
    cached = existing_by_key.get(modern_key)
    if cached is None:
        if made_request:
            await sleep_fn(config.PER_HOST_DELAY)
        modern_result = await _record_modern_probe(
            client, url(), user_agent, authority, bucket, host_header, sni, insecure_client,
            target_id, connect, port, path, dns_result, output_path, existing_by_key, modern_key,
            scheme_state["scheme"])
        made_request = True

        # T26/T35: this target's very first request is also its one chance to
        # self-correct a wrong scheme guess. Both diagnostics are path-
        # independent, so catching them here bounds the cost to exactly one
        # wasted connection and fixes the scheme for every request that
        # follows, on every path, for the rest of this target's walk.
        if not scheme_state["checked"]:
            scheme_state["checked"] = True
            corrected = _corrected_scheme(modern_result, scheme_state["scheme"])
            if corrected:
                scheme_state["scheme"] = corrected
                await sleep_fn(config.PER_HOST_DELAY)
                modern_result = await _record_modern_probe(
                    client, url(), user_agent, authority, bucket, host_header, sni,
                    insecure_client, target_id, connect, port, path, dns_result,
                    output_path, existing_by_key, modern_key, scheme_state["scheme"])
    else:
        modern_result = cached
        # T26: a resumed run rebuilds scheme_state from scratch, so a cache hit
        # must re-derive the correction from the cached record itself instead
        # of trusting the fresh in-memory guess - otherwise a target whose
        # scheme was already corrected in a prior (interrupted) run would have
        # its remaining POST/GET issued at the original wrong guess, caching
        # that wrong-scheme miss permanently. Recent records carry their own
        # "scheme" verbatim; a legacy record with none falls back to the same
        # diagnostic-sniffing the live path uses.
        if not scheme_state["checked"]:
            scheme_state["checked"] = True
            if cached.get("scheme"):
                scheme_state["scheme"] = cached["scheme"]
            corrected = _corrected_scheme(cached, scheme_state["scheme"])
            if corrected:
                scheme_state["scheme"] = corrected
                # T35: unlike T26's nginx-400, a wrong-scheme TLS failure is a
                # tcp-layer record with an error, which short-circuits the whole
                # ladder a few lines below. Re-deriving the scheme without
                # re-issuing would leave that miss cached forever and the target
                # never probed at the right scheme - the exact failure mode the
                # T26 resume path was written to avoid. So resume re-issues too.
                await sleep_fn(config.PER_HOST_DELAY)
                modern_result = await _record_modern_probe(
                    client, url(), user_agent, authority, bucket, host_header, sni,
                    insecure_client, target_id, connect, port, path, dns_result,
                    output_path, existing_by_key, modern_key, scheme_state["scheme"])
                made_request = True

    if modern_result.get("tier") == "high":
        return modern_result, None, made_request
    # A modern probe that never reached HTTP means the port is shut or the TLS
    # handshake failed - the legacy POST to the same address would hit exactly
    # the same wall. Short-circuit, or ungating this probe would double every
    # dead host's connection attempts (the same reasoning as hard_tcp_fail
    # below, just one rung earlier in the ladder).
    if modern_result["layer_reached"] == "tcp" and modern_result["error"]:
        return modern_result, None, made_request

    # POST initialize first, per the spec's transport-detection ladder - it is
    # the request that actually proves a handshake, so it must never be
    # skipped just because an earlier run (or an earlier path) already saw a
    # high-tier GET.
    post_key = (target_id, connect, path, "POST")
    cached = existing_by_key.get(post_key)
    if cached is None:
        if made_request:
            await sleep_fn(config.PER_HOST_DELAY)
        # bucket is applied per network hop inside _probe_post (via
        # _with_stream/_send_with_redirects), not wrapped here - a redirect
        # follow issues more than one hop for this single logical request.
        post_result = await _probe_post(client, url(), user_agent, mcp_scanner,
                                        authority, bucket, host_header, sni, insecure_client)
        made_request = True
        record = _capture_record(target_id, connect, port, authority, path, "POST",
                                  post_result["layer_reached"], dns_result,
                                  post_result["http_status"], post_result["headers"],
                                  post_result["body_snippet"], post_result["tier"],
                                  post_result["error"], post_result["cert_valid"],
                                  post_result.get("final_host"), post_result.get("final_path"),
                                  scheme_state["scheme"], post_result.get("error_detail"))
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
        get_key = (target_id, connect, path, "GET")
        cached = existing_by_key.get(get_key)
        if cached is None:
            await sleep_fn(config.PER_HOST_DELAY)
            get_result = await _probe_get(client, url(), user_agent, mcp_scanner,
                                          authority, bucket, host_header, sni, insecure_client)
            made_request = True
            record = _capture_record(target_id, connect, port, authority, path, "GET",
                                      get_result["layer_reached"], dns_result,
                                      get_result["http_status"], get_result["headers"],
                                      get_result["body_snippet"], get_result["tier"],
                                      get_result["error"], get_result["cert_valid"],
                                      get_result.get("final_host"), get_result.get("final_path"),
                                      scheme_state["scheme"], get_result.get("error_detail"))
            append_jsonl(output_path, record)
            existing_by_key[get_key] = record
        else:
            get_result = cached

    return post_result, get_result, made_request


async def _walk_paths(target_id, connect, authority, port, host_header, sni, scheme_state,
                       dns_result, client, user_agent, mcp_scanner, bucket, sleep_fn,
                       output_path, existing_by_key, insecure_client, extra_paths):
    """One full path walk (registry paths, then primary, then legacy if
    warranted) against one connect address. Returns (found_high, hard_tcp_fail).

    T33: extra_paths are registry-supplied - endpoints a registry explicitly
    published, not guesses like PRIMARY_PATHS - so every one of them is probed
    even after an earlier one already hit tier=high. The short-circuit on a
    high-tier hit is kept for PRIMARY_PATHS/LEGACY_PATHS; a hard TCP failure
    still breaks out of the registry phase immediately (address-level, not
    path-dependent)."""
    found_high = False
    hard_tcp_fail = False
    any_signal = False
    made_request = False
    tried = set()

    registry_queue = list(extra_paths)
    while registry_queue:
        path = registry_queue.pop(0)
        if path in tried:
            continue
        tried.add(path)

        post_result, get_result, made_request = await _probe_path(
            target_id, connect, authority, port, host_header, sni, path, scheme_state,
            dns_result, client, user_agent, mcp_scanner, bucket, sleep_fn,
            output_path, existing_by_key, made_request, insecure_client)

        if post_result["tier"] == "high" or (get_result and get_result["tier"] == "high"):
            found_high = True

        if post_result["tier"] is not None or (get_result and get_result["tier"] is not None):
            any_signal = True

        # A hard connection failure to THIS address is address-level, not
        # path-dependent (it fails before any Host/SNI is even sent): the
        # remaining paths against the same address would fail identically.
        if post_result["layer_reached"] == "tcp" and post_result["error"]:
            hard_tcp_fail = True
            break

        # RFC 9728 harvest (T15): zero extra requests - a WWW-Authenticate
        # naming this same target's endpoint path gets probed too, even if it
        # falls outside PRIMARY_PATHS/LEGACY_PATHS.
        for result in (post_result, get_result):
            if result is None:
                continue
            implied = _harvest_oauth_path(result.get("headers"), authority)
            if implied and implied not in tried and implied not in registry_queue:
                registry_queue.append(implied)

    # PRIMARY_PATHS defaults: unreached once the registry phase already
    # proved (found_high) or killed (hard_tcp_fail) this address - otherwise
    # short-circuits on the first high-tier hit exactly as before T33.
    if not found_high and not hard_tcp_fail:
        paths_to_try = [p for p in PRIMARY_PATHS if p not in tried]

        while paths_to_try:
            path = paths_to_try.pop(0)
            if path in tried:
                continue
            tried.add(path)

            post_result, get_result, made_request = await _probe_path(
                target_id, connect, authority, port, host_header, sni, path, scheme_state,
                dns_result, client, user_agent, mcp_scanner, bucket, sleep_fn,
                output_path, existing_by_key, made_request, insecure_client)

            if post_result["tier"] == "high" or (get_result and get_result["tier"] == "high"):
                found_high = True
                break

            if post_result["tier"] is not None or (get_result and get_result["tier"] is not None):
                any_signal = True

            if post_result["layer_reached"] == "tcp" and post_result["error"]:
                hard_tcp_fail = True
                break

            for result in (post_result, get_result):
                if result is None:
                    continue
                implied = _harvest_oauth_path(result.get("headers"), authority)
                if implied and implied not in tried and implied not in paths_to_try:
                    paths_to_try.append(implied)

    # Legacy-transport branch (T15): only when this walk already showed an
    # MCP signal - never on the silent majority - so a post-T14 re-probe can
    # re-measure whether these three still yield nothing, at a bounded cost.
    if not found_high and not hard_tcp_fail and any_signal:
        for path in LEGACY_PATHS:
            if path in tried:
                continue
            tried.add(path)

            post_result, get_result, made_request = await _probe_path(
                target_id, connect, authority, port, host_header, sni, path, scheme_state,
                dns_result, client, user_agent, mcp_scanner, bucket, sleep_fn,
                output_path, existing_by_key, made_request, insecure_client)

            if post_result["tier"] == "high" or (get_result and get_result["tier"] == "high"):
                found_high = True
                break

    return found_high, hard_tcp_fail


def _is_slashless_location_artifact(host, from_url):
    """True when `host` is not a hostname at all, but the origin server's own
    hostname with a path segment welded onto it - the signature of a redirect
    built as host + path with the "/" left out.

    Observed 11 times: `guutit.app` answering /mcp with
    `Location: https://guutit.appmcp`, and two more servers doing the same.
    That is the REMOTE server's bug, and we parsed it faithfully; the defect is
    ours only from here on, because minting `guutit.appmcp` as a candidate
    invents a domain nobody owns and then asks a registry whether it is free.

    Today those land on undelegated pseudo-TLDs (`appmcp`, `mxapi`, `comapi`)
    so RDAP answers INCONCLUSIVE and nothing is reported. That is luck, not a
    check: a server on `foo.co` redirecting to /m yields `foo.com`, which is
    registrable, unrelated to this research, and would be published as a
    takeoverable MCP host. Cheap to refuse, expensive to get wrong.
    """
    segment = httpx.URL(from_url).path.strip("/").split("/")[0]
    if not segment or not host.endswith(segment):
        return False
    stem = host[: -len(segment)]
    # The stem has to be a hostname in its own right, or this is a coincidence
    # (a genuine redirect to a host that merely ends in "api") and not an
    # artifact. Requiring the dot is what keeps the 7 real dangling targets in.
    return "." in stem and not stem.endswith(".")


def _record_redirect_findings(sink, from_target_id, from_port, output_path, existing_by_key):
    """Turn refused cross-host redirects into evidence. A dangling target is
    emitted as its OWN dark capture (method REDIRECT, dns-layer, carrying the
    dangling DNS result) so stage 3 classifies it and stage 4 evaluates it for
    takeover - it is a candidate reached ONLY via the redirect, which the
    seed-authority darkness test would otherwise miss. An SSRF block is logged,
    not followed."""
    for note in sink:
        host = note["host"]
        if note["verdict"] == "block_ssrf":
            logger.warning("blocked redirect to internal address: %s (from %s, %s)",
                           host, from_target_id, note["from_url"])
            continue
        # verdict == "dangling"
        if _is_slashless_location_artifact(host, note["from_url"]):
            logger.warning("ignoring malformed redirect location: %s (from %s, %s)",
                           host, from_target_id, note["from_url"])
            continue
        rt_port = note["port"] or from_port
        rt_id = f"{host}:{rt_port}"
        key = (rt_id, None, "", "REDIRECT")
        if key in existing_by_key:
            continue
        record = _capture_record(rt_id, None, rt_port, host, "", "REDIRECT",
                                 "dns", note["dns_result"], None, {}, "", None, None)
        record["reached_via_redirect_from"] = from_target_id
        append_jsonl(output_path, record)
        existing_by_key[key] = record


async def _probe_target(target, mcp_scanner, resolver, client, bucket, user_agent,
                         sleep_fn, output_path, existing_by_key, dns_cache,
                         insecure_client=None, *, gate):
    # gate is required, and keyword-only so it can't be lost among the trailing
    # optionals: a caller that forgets it would probe with no throttle at all.
    target_id = target["target_id"]
    authority = target["authority"]
    port = target["port"]
    is_ip = target.get("kind") == "ip"
    # T26: shared for the whole target (every connect candidate, every path) so
    # the guess is corrected at most once - see _looks_like_https_required.
    scheme_state = {"scheme": _scheme_for_port(port), "checked": False}

    # DNS is only the darkness test now - never the connect target (T15): we
    # always resolve the NAME regardless of which connect_ips address we dial,
    # so a name that has gone NXDOMAIN reads as dark even while a stale
    # connect_ips entry still answers. Keyed on the authority alone (T16): the
    # answer is a function of the name, not of which target/port recorded it.
    #
    # Resolution runs under the fan-out semaphore but under NO host lock: the
    # load lands on a recursive resolver, not on the target machine, and the
    # answer is what _host_key needs to pick the lock for a name-only target -
    # so it has to happen first. Taking a lock later, after this slot is
    # released, is what keeps the acquisition order lock-then-semaphore (see
    # _HostGate).
    dns_result = dns_cache.get(authority)
    if dns_result is None:
        if is_ip:
            dns_result = {"status": "LITERAL", "a": [authority], "aaaa": [], "cname_chain": []}
        else:
            async with gate.fanout():
                dns_result = await resolve_host(authority, resolver, sleep_fn)
        dns_cache[authority] = dns_result

    host_header = None if is_ip else authority
    sni = None if is_ip else authority
    extra_paths = [p for p in (target.get("paths") or []) if p]

    # Arm cross-host redirect vetting for every request this target issues, and
    # collect what it refused to follow (see _send_with_redirects). Set on THIS
    # task's context copy, so concurrent targets keep independent sinks.
    redirect_sink = []
    _REDIRECT_CTX.set((resolver, sleep_fn, redirect_sink))

    # connect_ips is a fallback list of REAL, distinct addresses (not just
    # Host-header variations of one pinned IP, as the old per-name candidate
    # list was) - advance past one only on a hard TCP failure; anything else
    # (found_high, a plain miss, a non-connection error) is this target's
    # answer. An ip-kind target has no separate connect_ips: the authority
    # IS the literal address, so it's the one address tried (recorded as the
    # capture's `ip`, not None). A name-only target (empty connect_ips, kind
    # "name") has no recorded address at all: dial the authority directly and
    # let httpx resolve it - `ip` stays None, since no literal address is known.
    #
    # One host lock per WALK, not per target: a walk aims every one of its
    # requests at exactly one address, and advancing to the next connect_ips
    # entry aims them at a different machine, which is a different lane. A
    # lock spanning the whole target would hold the first address's lane
    # while probing the second's, and leave the second unserialized.
    candidates = target.get("connect_ips") or ([authority] if is_ip else [None])
    for connect in candidates:
        async with gate.hold(_host_key(connect, authority, dns_result), authority):
            found_high, hard_tcp_fail = await _walk_paths(
                target_id, connect, authority, port, host_header, sni, scheme_state,
                dns_result, client, user_agent, mcp_scanner, bucket, sleep_fn,
                output_path, existing_by_key, insecure_client, list(extra_paths))
        if not hard_tcp_fail:
            break

    _record_redirect_findings(redirect_sink, target_id, port, output_path, existing_by_key)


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

    targets = read_stage(input_path)
    existing_by_key = {_capture_key(r): r for r in read_jsonl(output_path)}
    # dns_cache keyed on host alone (T16): a name is resolved once regardless
    # of which target/port recorded it, whether the capture predates T16 (no
    # target_id) or not - "host" means the same thing in both shapes.
    dns_cache = {
        r["host"]: r["dns"] for r in existing_by_key.values()
        if r.get("host") and r.get("dns")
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

    resolver = resolver or make_resolver()
    # Same injected clock the DNS retries and PER_HOST_DELAY use. In production
    # sleep_fn IS asyncio.sleep, so the global rate limit is unchanged; under an
    # offline test it stops the bucket spacing requests on REAL time, which
    # otherwise makes every stage-2 test wait 1/HTTP_RATE_LIMIT per request and
    # hides all concurrency behind that gap (CLAUDE.md: inject the clock).
    bucket = TokenBucket(config.HTTP_RATE_LIMIT, sleep_fn=sleep_fn)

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

    # Probe distinct targets concurrently. The gate bounds fan-out AND serializes
    # per host - it is taken inside _probe_target rather than around it, because
    # the host lock can only be chosen once DNS has answered, and because a target
    # queued behind a busy host must not be sitting on a fan-out slot while it
    # waits (see _HostGate). Appends and the shared dedup dicts carry no `await`,
    # so within one event loop they are atomic — no lock needed. Per-target errors
    # are isolated so one bad host cannot abort a census of thousands.
    gate = _HostGate(config.PROBE_CONCURRENCY)

    async def _one(target):
        try:
            await _probe_target(target, mcp_scanner, resolver, client,
                                 bucket, user_agent, sleep_fn, output_path,
                                 existing_by_key, dns_cache, insecure_client,
                                 gate=gate)
        except _OUR_BUG:
            # Same reasoning as _with_stream's guard, one level up and with a
            # worse failure: this target produces NO captures at all, and a
            # census of thousands hides the log line. Isolating a bad HOST is
            # the point of this handler; isolating a bug in our own code just
            # shrinks the census silently.
            raise
        except Exception:
            logger.exception("probe failed for %s", target.get("target_id"))

    async def _main():
        try:
            await asyncio.gather(*(_one(t) for t in targets))
        finally:
            if owns_client:
                await client.aclose()
                if insecure_client is not None:
                    await insecure_client.aclose()

    asyncio.run(_main())
