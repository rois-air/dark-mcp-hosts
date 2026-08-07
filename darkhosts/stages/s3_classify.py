"""Stage 3: classify live vs dark (pure), plus the two-axis MCP state taxonomy.

Purely a function of data/02_captures.jsonl - no network, deterministic,
re-runnable. Groups captures by (ip, port) and assigns exactly one
resolution_status per target, favoring the most specific dark signal
(a dangling CNAME) over the blanket "nothing resolved" one, and never
calling anything dark on ambiguous DNS evidence (SERVFAIL/timeout ->
INCONCLUSIVE, routed to review, never a candidate).

resolution_status/DARK_STATUSES/classify_target are kept unchanged (and
still consumed by s4/s5/s6) alongside two new orthogonal fields -
`liveness` (connectivity depth, independent of MCP evidence) and
`mcp_state` (what the per-capture evidence proves about MCP) - computed
from per-capture evidence primitives, per the T12 taxonomy rewrite.
"""
import ipaddress
import json
import re
from urllib.parse import urlsplit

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


# --- Two-axis MCP state taxonomy (T12) -------------------------------------
#
# MCPTEXT hint list is intentionally open-ended per the PRD ("..."): it is an
# empirical catalogue of SDK/framework body strings observed on real captures
# that name an MCP-specific condition, not a spec-defined vocabulary.
MCPTEXT_KWS = (
    "session-id required", "session header required", "server not initialized",
    "stateless mode", "streamable http", "streamable-http", "session not found",
    "serverinfo", "protocolversion",
)
WAF_BODY_KWS = ("cloudflare", "akamai", "incapsula", "imperva", "sucuri", "mod_security")
AUTH_WORD_RE = re.compile(r"auth|unauthoriz|token|credential", re.I)
DISABLED_RE = re.compile(r"\b(?:mcp|ai)\b[^.]{0,30}not enabled")


def _parse_jsonrpc(body):
    """Best-effort JSON-RPC 2.0 extraction from a (possibly SSE-wrapped,
    possibly cap-truncated) body_snippet. handshake/is_result only come from
    a FULL parse - an unclosed "result" fragment at the 2048-byte cap is not
    a parsed result, so it is not counted as proof of one; the regex fallback
    exists only to recover the jsonrpc/auth-error signal from a truncated body.
    """
    body = body or ""
    candidates = [body.strip()]
    for line in body.splitlines():
        line = line.strip()
        if line.lower().startswith("data:"):
            candidates.append(line[len("data:"):].strip())

    for cand in candidates:
        if not cand.startswith("{"):
            continue
        try:
            doc = json.loads(cand)
        except json.JSONDecodeError:
            continue
        if isinstance(doc, dict) and doc.get("jsonrpc") == "2.0":
            result = doc.get("result")
            handshake = isinstance(result, dict) and ("serverInfo" in result or "protocolVersion" in result)
            is_result = "result" in doc and "error" not in doc
            error = doc.get("error")
            auth_error = False
            if isinstance(error, dict):
                msg = f"{error.get('message', '')} {error.get('data', '')}"
                auth_error = bool(AUTH_WORD_RE.search(msg))
            return {"jsonrpc": True, "handshake": handshake, "is_result": is_result, "auth_error": auth_error}

    if re.search(r'"jsonrpc"\s*:\s*"2\.0"', body):
        has_error = '"error"' in body
        auth_error = has_error and bool(AUTH_WORD_RE.search(body))
        return {"jsonrpc": True, "handshake": False, "is_result": False, "auth_error": auth_error}

    return {"jsonrpc": False, "handshake": False, "is_result": False, "auth_error": False}


def capture_evidence(c):
    """Per-capture evidence primitives, per the T12 taxonomy. Returns a dict
    of booleans (SESSION_HDR, PROTO_HDR, JSONRPC, HANDSHAKE, JSONRPC_AUTH,
    BEARER, RFC9728, BEARER_MCP, DISABLED, MCPTEXT, CORS, REDIR, WAF) plus
    the raw http_status for state-decision use.
    """
    headers = {k.lower(): v for k, v in (c.get("headers") or {}).items()}
    body = c.get("body_snippet") or ""
    body_l = body.lower()
    status = c.get("http_status")

    # Negative rule: a 200 with no body and no declared content type proves
    # nothing - most of this population is Metabase's Ring stack answering an
    # unmatched POST, not an MCP signal of any kind.
    if status == 200 and headers.get("content-length") == "0" and not headers.get("content-type"):
        return dict(session_hdr=False, proto_hdr=False, jsonrpc=False, handshake=False,
                    is_2xx_result=False, auth_error=False, bearer=False, rfc9728=False,
                    bearer_mcp=False, disabled=False, mcptext=False, cors=False,
                    redir=False, waf=False, status=status)

    session_hdr = "mcp-session-id" in headers
    proto_hdr = "mcp-protocol-version" in headers
    jr = _parse_jsonrpc(body)
    is_2xx = status is not None and 200 <= status < 300
    is_2xx_result = jr["is_result"] and is_2xx

    www_auth = headers.get("www-authenticate", "")
    bearer = www_auth.strip().lower().startswith("bearer")
    rfc9728 = bearer and "resource_metadata=" in www_auth.lower()
    bearer_mcp = bearer and bool(re.search(r"\bmcp\b", www_auth, re.I))

    disabled = bool(DISABLED_RE.search(body_l))
    mcptext = any(kw in body_l for kw in MCPTEXT_KWS)

    cors_expose = headers.get("access-control-expose-headers", "").lower()
    cors_allow = headers.get("access-control-allow-headers", "").lower()
    cors = any("mcp-session-id" in v or "mcp-protocol-version" in v for v in (cors_expose, cors_allow))

    redir = status is not None and 300 <= status < 400
    # WAF fingerprints are matched against body + headers, not body alone: a
    # Cloudflare/Akamai edge block often names itself only in a `server` or
    # `cf-ray`-style header, with a generic "Forbidden" body.
    response_text = body_l + " " + " ".join(str(v).lower() for v in headers.values())
    waf = status == 429 or (status in (403, 503) and any(w in response_text for w in WAF_BODY_KWS))

    return dict(session_hdr=session_hdr, proto_hdr=proto_hdr, jsonrpc=jr["jsonrpc"],
                handshake=jr["handshake"], is_2xx_result=is_2xx_result, auth_error=jr["auth_error"],
                bearer=bearer, rfc9728=rfc9728, bearer_mcp=bearer_mcp, disabled=disabled,
                mcptext=mcptext, cors=cors, redir=redir, waf=waf, status=status)


def endpoint_proof(ev):
    """ENDPOINT_PROOF: this exact URL is an MCP endpoint. CORS is deliberately
    excluded - it only proves the deployment speaks MCP somewhere."""
    return ev["handshake"] or ev["session_hdr"] or ev["proto_hdr"] or ev["jsonrpc"] or ev["mcptext"] or ev["disabled"]


def classify_liveness(captures):
    """Connectivity depth reached, independent of any MCP evidence."""
    if any(c.get("layer_reached") == "http" for c in captures):
        return "HTTP_OK"
    if any(c.get("layer_reached") == "tls" for c in captures):
        return "TLS_ONLY"

    host_dns = _host_dns(captures)
    dangling = [h for h, d in host_dns if d["cname_chain"] and d["status"] != "OK"]
    if dangling:
        return "DANGLING_CNAME"
    if host_dns and all(d["status"] in ("NXDOMAIN", "NO_RECORDS") for _, d in host_dns):
        return "NO_DNS"
    if [h for h, d in host_dns if d["status"] == "OK"]:
        return "DEAD_A_RECORD"
    return "DNS_INCONCLUSIVE"


def classify_mcp_state(captures):
    """Decide mcp_state in strict first-match order over per-capture evidence."""
    evs = [capture_evidence(c) for c in captures if c.get("layer_reached") == "http"]
    http_reached = len(evs) > 0
    tls_reached = any(c.get("layer_reached") == "tls" for c in captures)

    handshake_any = any(e["handshake"] for e in evs)
    open_2xx_any = any(e["is_2xx_result"] for e in evs)
    session_2xx_any = any(e["session_hdr"] and e["status"] is not None and 200 <= e["status"] < 300 for e in evs)
    disabled_any = any(e["disabled"] for e in evs)
    auth_challenge_any = any(
        e["status"] in (401, 403) and (e["rfc9728"] or e["bearer_mcp"] or e["auth_error"] or (e["bearer"] and endpoint_proof(e)))
        for e in evs
    )
    rfc9728_any = any(e["rfc9728"] for e in evs)
    endpoint_proof_any = any(endpoint_proof(e) for e in evs)
    cors_any = any(e["cors"] for e in evs)
    waf_any = any(e["waf"] for e in evs)
    all_redir = http_reached and all(e["redir"] for e in evs)

    if handshake_any or open_2xx_any:
        return "MCP_OPEN"
    if session_2xx_any:
        return "MCP_OPEN_UNCONFIRMED"
    if disabled_any:
        return "MCP_PRESENT_DISABLED"
    if auth_challenge_any or rfc9728_any:
        return "MCP_AUTH_PROTECTED"
    if endpoint_proof_any:
        return "MCP_ENDPOINT_PROBE_FAILED"
    if cors_any:
        return "MCP_PRESENT_UNREACHED"
    if http_reached and not all_redir and not waf_any:
        return "NOT_MCP_UNVERIFIED"
    if all_redir:
        return "INDETERMINATE_REDIRECT"
    if waf_any:
        return "INDETERMINATE_WAF"
    if tls_reached:
        return "INDETERMINATE_TLS"
    return "UNREACHABLE"


def parse_rfc9728(resource_metadata_url):
    """Strip the /.well-known/oauth-protected-resource segment to recover the
    RFC 9728-implied (host, path) - lossless because RFC 9728 only ever
    inserts that segment, optionally followed by the resource path."""
    marker = "/.well-known/oauth-protected-resource"
    idx = resource_metadata_url.find(marker)
    if idx == -1:
        return None
    host = urlsplit(resource_metadata_url).hostname
    suffix = resource_metadata_url[idx + len(marker):].split("?")[0].split("#")[0]
    return host, (suffix or "/")


def extract_oauth_info(captures):
    """First resource_metadata value seen on any capture's WWW-Authenticate
    header, plus its RFC 9728-implied (host, path) - zero extra requests."""
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        headers = {k.lower(): v for k, v in (c.get("headers") or {}).items()}
        m = re.search(r'resource_metadata="([^"]+)"', headers.get("www-authenticate", ""))
        if m:
            url = m.group(1)
            implied = parse_rfc9728(url)
            if implied:
                return url, implied[0], implied[1]
            return url, None, None
    return None, None, None


def detect_framework(captures):
    """Header/body signature fingerprint - an SDK/framework attribution, not
    an MCP-state decision."""
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        headers = {k.lower(): v for k, v in (c.get("headers") or {}).items()}
        body_l = (c.get("body_snippet") or "").lower()
        expose = headers.get("access-control-expose-headers", "").lower()
        if "x-metabase-version" in headers:
            return "Metabase"
        if headers.get("x-powered-by", "").lower() == "express" and "mcp-session-id" in expose:
            return "Express/TS-SDK"
        if 'realm="phoenix-mcp"' in headers.get("www-authenticate", "").lower():
            return "phoenix-mcp"
        if headers.get("server", "").lower() == "uvicorn":
            return "FastMCP/uvicorn"
        if "session header required" in body_l:
            return "Autodesk mcp-proxy"
        if headers.get("server", "").lower() == "kestrel":
            return "Kestrel"
    return None


def compute_cors_scope(captures):
    """global vs path_scoped: a CORS banner emitted on several distinct paths,
    or on a 404, is a global middleware emitter, not a per-endpoint one."""
    cors_paths = set()
    saw_404 = False
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        ev = capture_evidence(c)
        if ev["cors"]:
            cors_paths.add(c.get("path"))
            if c.get("http_status") == 404:
                saw_404 = True
    if not cors_paths:
        return None
    return "global" if len(cors_paths) >= 2 or saw_404 else "path_scoped"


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
        oauth_resource_metadata, oauth_implied_host, oauth_implied_path = extract_oauth_info(captures)
        records.append({
            "ip": ip,
            "port": port,
            "resolution_status": status,
            "evidence": evidence,
            "dark_hosts": dark_hosts,
            "liveness": classify_liveness(captures),
            "mcp_state": classify_mcp_state(captures),
            "framework": detect_framework(captures),
            "cors_scope": compute_cors_scope(captures),
            "oauth_resource_metadata": oauth_resource_metadata,
            "oauth_implied_host": oauth_implied_host,
            "oauth_implied_path": oauth_implied_path,
        })

    write_stage(output_path, records)
    return records
