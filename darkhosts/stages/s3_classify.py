"""Stage 3: classify live vs dark (pure), plus the two-axis MCP state taxonomy.

Purely a function of data/02_captures.jsonl - no network, deterministic,
re-runnable. Groups captures by (ip, port) and assigns exactly one
resolution_status per target (the legacy field, kept for one release and still
consumed by s4/s5/s6), plus two new orthogonal fields:

  - `liveness`  : connectivity depth reached, independent of any MCP evidence.
  - `mcp_state` : what the per-capture evidence proves about MCP.

The evidence primitives + first-match state machine below are ported VERBATIM
from the T12 reference derivation (tests/fixtures/t12_reference/final_counts.py,
authored by the mcp-server-discovery-research session). The reference's
per-target output (final_states.json) is the hard contract; do not re-derive
this from the story prose (that drifted 24 targets in compensating pairs while
the aggregate histogram still matched to within 1). Any change here must keep
test_s3_golden's 2,298-target equality green or regenerate the fixture in its
own commit.
"""
import ipaddress
import json
import logging
import re
from urllib.parse import urlsplit

from .. import config
from ..util_io import write_stage

log = logging.getLogger(__name__)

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
# Ported verbatim from tests/fixtures/t12_reference/final_counts.py. The regex
# surface IS the definition; the integers it produces are one surface's
# predictions, not measurements, so do not "tidy" a pattern without
# regenerating the golden fixture.
REDIR_STATUSES = {301, 302, 303, 307, 308}
AUTH_RE = re.compile(
    r'unauthor|auth\w*\s+required|missing.*(token|credential|api key|authorization)'
    r'|invalid.*token|no authorization|bearer token|api key|autentica|oauth|forbidden',
    re.I,
)
DISABLED_RE = re.compile(
    r'mcp server is not enabled|ai features are not enabled|mcp (is )?disabled', re.I)
MCPTEXT_RE = re.compile(
    r'(session\s*id\s*(required|missing)|missing session id|session header required|'
    r'server not initialized|mcp[- ]session[- ]id|stateless mode|use post\s*/?\s*mcp|'
    r'streamable http|sse (transport|streams?) (uses|not supported)|'
    r'notifications/initialized|protocolversion|jsonrpc)',
    re.I,
)
RM_RE = re.compile(r'resource_metadata\s*=\s*"?([^",\s]+)', re.I)
WAF_RE = re.compile(
    r'cloudflare|attention required|access denied|akamai|incapsula|request blocked|'
    r'imperva|mod_security|sucuri', re.I)
CORS_KEYS = ("access-control-expose-headers", "access-control-allow-headers")
CORS_TOKENS = ("mcp-session-id", "mcp-protocol-version")

# T18: 2026-07-28 protocol revision mandated JSON-RPC failure bodies -
# positive MCP evidence, but ONLY when they come from the modern probe
# itself (capture method=="MODERN", see s2_probe._probe_modern). The same
# codes/status pairs on a legacy POST initialize predate this revision and
# must not be reinterpreted - that would silently redefine existing
# golden-fixture targets (T12's frozen 58,448-capture baseline has no
# MODERN-method captures, so this is a no-op over it by construction).
MODERN_ERROR_CODES_BY_STATUS = {
    400: (-32020, -32021, -32022),  # HeaderMismatch, MissingRequiredClientCapability,
                                     # UnsupportedProtocolVersionError
    404: (-32601,),          # unimplemented method - the JSON-RPC body is what
                              # distinguishes this from a legacy HTTP+SSE 404
}

# T18: the keys unique to a 2026-07-28 DiscoverResult. `resultType` is the
# single best era discriminator (Result.required == ["resultType"] in this
# revision and in no earlier one); `supportedVersions` and the relocated
# serverInfo are the other two. Same MODERN-method gate as the error codes.
MODERN_DISCOVER_SERVER_INFO_KEY = "io.modelcontextprotocol/serverInfo"

# ENDPOINT_PROOF: this exact URL is an MCP endpoint. CORS is deliberately
# excluded - it only proves the deployment speaks MCP *somewhere*.
PROOF = {"HANDSHAKE", "SESSION_HDR", "PROTO_HDR", "JSONRPC", "MCPTEXT", "DISABLED",
         "MODERN_ERROR", "MODERN_DISCOVER"}


def _headers_lower(c):
    return {k.lower(): (v or "") for k, v in (c.get("headers") or {}).items()}


def _sse_docs(body):
    """Every recoverable JSON object in a body: each SSE `data:` line first,
    then the whole body as a fallback. Mirrors the reference docs()."""
    out = []
    for line in (body or "").splitlines():
        line = line.strip()
        if line.startswith("data:"):
            try:
                doc = json.loads(line[5:].strip())
                if isinstance(doc, dict):
                    out.append(doc)
            except Exception:
                pass
    if not out:
        try:
            doc = json.loads(body or "")
            if isinstance(doc, dict):
                out.append(doc)
        except Exception:
            pass
    return out


def _discover_result(doc):
    """The DiscoverResult inside a JSON-RPC doc, or None.

    T18. A successful 2026-07-28 `server/discover` reply carries none of the
    keys HANDSHAKE looks for: `serverInfo` moved to
    `result._meta["io.modelcontextprotocol/serverInfo"]` and the version field
    is `supportedVersions`, plural, so the strongest positive evidence the
    protocol can produce used to classify as MCP_ENDPOINT_PROBE_FAILED. Any one
    of the three era-unique keys identifies the shape."""
    if not isinstance(doc, dict) or doc.get("jsonrpc") != "2.0":
        return None
    r = doc.get("result")
    if not isinstance(r, dict):
        return None
    meta = r.get("_meta")
    if ("supportedVersions" in r or "resultType" in r
            or (isinstance(meta, dict) and MODERN_DISCOVER_SERVER_INFO_KEY in meta)):
        return r
    return None


def _discover_results(captures):
    """(capture, DiscoverResult) for every modern-era discover success, in
    capture order. Not gated on method=="MODERN": unlike the mandated error
    codes, which a legacy server can emit for unrelated reasons, these three
    keys exist in no revision before 2026-07-28, so the shape is self-gating."""
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        for d in _sse_docs(c.get("body_snippet") or ""):
            r = _discover_result(d)
            if r is not None:
                yield c, r


def capture_evidence(c):
    """Per-capture evidence primitives, as a set of tags. Verbatim port of the
    reference ev(). Non-HTTP captures short-circuit to a single connectivity
    tag (TLS_ONLY / CONNFAIL / DNSONLY - the last for layer_reached=='dns',
    which does occur in the census, ~627 captures)."""
    E = set()
    if c["layer_reached"] != "http":
        E.add({"tls": "TLS_ONLY", "tcp": "CONNFAIL"}.get(c["layer_reached"], "DNSONLY"))
        return E
    L = _headers_lower(c)
    b = c["body_snippet"] or ""
    s = c["http_status"]
    if "mcp-session-id" in L:
        E.add("SESSION_HDR")
    if "mcp-protocol-version" in L:
        E.add("PROTO_HDR")
    if any(t in L.get(k, "").lower() for k in CORS_KEYS for t in CORS_TOKENS):
        E.add("CORS")
    for d in _sse_docs(b):
        if d.get("jsonrpc") == "2.0":
            E.add("JSONRPC")
            r = d.get("result")
            if isinstance(r, dict) and ("serverInfo" in r or "protocolVersion" in r):
                E.add("HANDSHAKE")
            # T18: the modern-era equivalent of HANDSHAKE. Gated on
            # method=="MODERN" for the same reason MODERN_ERROR is - a legacy
            # capture must never be reinterpreted as modern-era evidence, which
            # would silently redefine frozen golden-fixture targets.
            if c.get("method") == "MODERN" and _discover_result(d) is not None:
                E.add("MODERN_DISCOVER")
            er = d.get("error")
            if isinstance(er, dict):
                if (c.get("method") == "MODERN"
                        and er.get("code") in MODERN_ERROR_CODES_BY_STATUS.get(s, ())):
                    E.add("MODERN_ERROR")
                elif AUTH_RE.search(str(er.get("message") or "") + json.dumps(er.get("data") or "")):
                    E.add("JSONRPC_AUTH")
                else:
                    E.add("JSONRPC_ERR")
    wa = L.get("www-authenticate", "")
    if wa:
        E.add("WWWAUTH")
        if wa.lower().startswith("bearer"):
            E.add("BEARER")
            if RM_RE.search(wa):
                E.add("RFC9728")
            if re.search(r'\bmcp\b', wa, re.I):
                E.add("BEARER_MCP")
    if DISABLED_RE.search(b):
        E.add("DISABLED")
    if MCPTEXT_RE.search(b[:config.BODY_SNIPPET_MAX]):
        E.add("MCPTEXT")
    if s in REDIR_STATUSES:
        E.add("REDIR")
    if s == 429 or (s in (403, 503) and WAF_RE.search(b)):
        E.add("WAF")
    return E


def endpoint_proof(ev):
    """True iff this capture's evidence set locates an MCP endpoint at the URL."""
    return bool(ev & PROOF)


def classify_mcp_state(captures):
    """Decide mcp_state in strict first-match order. Verbatim port of the
    reference mcp_state(): the second RFC9728-anywhere check runs AFTER
    MCP_ENDPOINT_PROBE_FAILED on purpose, and the `http` list drives the
    REDIRECT/WAF/NOT_MCP split (a per-capture 'all redirect' test the evidence
    union cannot express)."""
    ce = [(c, capture_evidence(c)) for c in captures]
    U = set()
    for _, e in ce:
        U |= e
    http = [(c, e) for c, e in ce if c["layer_reached"] == "http"]

    # T18: MODERN_DISCOVER needs no state of its own - an unauthenticated
    # `server/discover` success IS an open, callable MCP server, which is
    # exactly what MCP_OPEN means.
    if U & {"HANDSHAKE", "MODERN_DISCOVER"}:
        return "MCP_OPEN"
    if any("SESSION_HDR" in e and c["http_status"] and 200 <= c["http_status"] < 300 for c, e in ce):
        return "MCP_OPEN_UNCONFIRMED"
    if "DISABLED" in U:
        return "MCP_PRESENT_DISABLED"
    if any(("RFC9728" in e or "BEARER_MCP" in e or "JSONRPC_AUTH" in e or ("BEARER" in e and e & PROOF))
           and c["http_status"] in (401, 403) for c, e in ce):
        return "MCP_AUTH_PROTECTED"
    if any(e & PROOF for c, e in ce):
        return "MCP_ENDPOINT_PROBE_FAILED"
    if any("RFC9728" in e for c, e in ce):
        return "MCP_AUTH_PROTECTED"
    if "CORS" in U:
        return "MCP_PRESENT_UNREACHED"
    if http:
        if all("REDIR" in e for c, e in http):
            return "INDETERMINATE_REDIRECT"
        if any("WAF" in e for c, e in http):
            return "INDETERMINATE_WAF"
        return "NOT_MCP_UNVERIFIED"
    if "TLS_ONLY" in U:
        return "INDETERMINATE_TLS"
    return "UNREACHABLE"


def classify_liveness(captures):
    """Connectivity depth reached, independent of any MCP evidence. Verbatim
    port of the reference liveness()."""
    if any(c["layer_reached"] == "http" for c in captures):
        return "HTTP_OK"
    if any(c["layer_reached"] == "tls" for c in captures):
        return "TLS_ONLY"
    hd = {}
    for c in captures:
        if c.get("host"):
            hd.setdefault(c["host"], c["dns"])
    if hd and all(d["status"] in ("NXDOMAIN", "NO_RECORDS") for d in hd.values()):
        return "NO_DNS"
    if any(d["cname_chain"] and d["status"] != "OK" for d in hd.values()):
        return "DANGLING_CNAME"
    if any(d["status"] == "OK" or d["status"] == "LITERAL" for d in hd.values()):
        return "DEAD_A_RECORD"
    return "DNS_INCONCLUSIVE"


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


def extract_protocol_version(captures):
    """The protocol revision this target actually runs, and where it was read.

    Three sources, in confidence order:

      "discover"        - `result.supportedVersions` from a 2026-07-28
                          `server/discover` reply, reported as max(list). The
                          highest-confidence source there is, and the ONLY one
                          needing no ceiling/floor caveat: the list is the
                          server's exact declared capability, not the outcome of
                          a negotiation against whatever we happened to offer,
                          so there is no offer artifact to reason about. (The
                          full list is kept separately - see
                          extract_modern_supported_versions - because this field
                          is a single string by contract.)
      "handshake"       - `result.protocolVersion` from an initialize reply. The
                          only authoritative read. Since the probe offers
                          config.MCP_OFFER_VERSION (the newest revision that has
                          an initialize), a LOWER value here is the server's own
                          ceiling - the fallback, measured. A value EQUAL to the
                          offer means "supports the newest", not "supports only
                          this".
      "response_header" - an `MCP-Protocol-Version` response header, emitted
                          unprompted. Exact and free, but it is whatever the
                          server chose to advertise, not a negotiated answer.

    Returns (version, source), all None when none is present.
    """
    for _, r in _discover_results(captures):
        versions = [v for v in (r.get("supportedVersions") or []) if isinstance(v, str)]
        if versions:
            return max(versions), "discover"
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        for d in _sse_docs(c.get("body_snippet") or ""):
            r = d.get("result")
            if isinstance(r, dict) and isinstance(r.get("protocolVersion"), str):
                return r["protocolVersion"], "handshake"
    for c in captures:
        if c.get("layer_reached") != "http":
            continue
        v = _headers_lower(c).get("mcp-protocol-version")
        if v:
            return v, "response_header"
    return None, None


def extract_modern_supported_versions(captures):
    """The server's own list of supported protocol revisions (T18).

    Two shapes, both from the modern probe's one `server/discover` request:
    `result.supportedVersions` on a 200, and `error.data.supported` on a 400 +
    -32022. s2_probe parses whichever it got and stashes it on the capture at
    probe time, so the stashed value is preferred and costs nothing; the body is
    re-read as a fallback for captures written before that (or by anything that
    records a body without the side-channel field)."""
    for c in captures:
        if c.get("method") == "MODERN" and c.get("supported_versions"):
            return c["supported_versions"]
    for _, r in _discover_results(captures):
        versions = [v for v in (r.get("supportedVersions") or []) if isinstance(v, str)]
        if versions:
            return versions
    return None


def detect_framework(captures):
    """Header/body signature fingerprint - an SDK/framework attribution, not
    an MCP-state decision.

    T18 first: a 2026-07-28 `server/discover` result carries the server's own
    `_meta["io.modelcontextprotocol/serverInfo"]` with a name and a version.
    That is the server telling us what it is, so it outranks every header
    guess below it - `version` is appended only when non-empty (the reference
    python-sdk v2 testbed reports `""`)."""
    for _, r in _discover_results(captures):
        info = (r.get("_meta") or {}).get(MODERN_DISCOVER_SERVER_INFO_KEY)
        if not isinstance(info, dict):
            continue
        name = info.get("name")
        if not isinstance(name, str) or not name:
            continue
        version = info.get("version")
        if isinstance(version, str) and version:
            return f"{name} {version}"
        return name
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
        if "CORS" in capture_evidence(c):
            cors_paths.add(c.get("path"))
            if c.get("http_status") == 404:
                saw_404 = True
    if not cors_paths:
        return None
    return "global" if len(cors_paths) >= 2 or saw_404 else "path_scoped"


def soft_edge_diagnostics(grouped):
    """The two regex-sensitive counts the T12 criterion asks be LOGGED for a
    human eyeball, not asserted: targets whose only endpoint proof is the
    MCPTEXT regex (~53, the soft edge of MCP_ENDPOINT_PROBE_FAILED), and
    MCP_AUTH_PROTECTED targets resting solely on a bearer-realm-mcp challenge
    with neither RFC9728 nor a JSON-RPC auth envelope (~74). A drift is a
    signal to re-review, never an automatic failure."""
    mcptext_only = 0
    bearer_mcp_only = 0
    for captures in grouped.values():
        U = set()
        for c in captures:
            U |= capture_evidence(c)
        if U & PROOF == {"MCPTEXT"}:
            mcptext_only += 1
        if classify_mcp_state(captures) == "MCP_AUTH_PROTECTED" and not (
                "RFC9728" in U or "JSONRPC_AUTH" in U):
            bearer_mcp_only += 1
    return mcptext_only, bearer_mcp_only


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


def _iter_jsonl(path):
    """Stream a JSONL file one record at a time - never holds the whole file as
    an intermediate list (T16 points this stage at a much larger seed)."""
    import os
    if not os.path.exists(path):
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def target_id_for_capture(capture):
    """T16: captures are re-keyed on target_id going forward, but the capture
    file is append-only and sacred - a pre-T16 capture never gets rewritten
    to add one. Synthesize the same identity from the fields every capture
    (old or new) already carries: `host` is the vhost a capture was made
    against in both shapes, so this groups a legacy multi-name (ip,port)
    target back down to one target per name - the T16 fix for the
    one-live-host-wins collapse - instead of preserving the old collapsed
    grouping."""
    return capture.get("target_id") or f"{capture.get('host') or capture.get('ip')}:{capture['port']}"


# The complement of "not MCP, or too indeterminate to say": every state that
# means the census reached the target and found some positive MCP evidence,
# used for T16's per-source coverage report in stage 6.
MCP_POSITIVE_STATES = {
    "MCP_OPEN", "MCP_OPEN_UNCONFIRMED", "MCP_PRESENT_DISABLED",
    "MCP_AUTH_PROTECTED", "MCP_ENDPOINT_PROBE_FAILED", "MCP_PRESENT_UNREACHED",
}


def run(input_path=None, output_path=None):
    input_path = input_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["03"]

    grouped = {}
    for capture in _iter_jsonl(input_path):
        key = target_id_for_capture(capture)
        grouped.setdefault(key, []).append(capture)

    records = []
    for target_id in sorted(grouped):
        captures = grouped[target_id]
        status, evidence = classify_target(captures)
        host_dns = _host_dns(captures)
        # Per-host darkness, tracked independently of the target-level status so
        # a dark name on an otherwise-live IP stays visible (and reaches stage 4)
        # instead of being swallowed by a live sibling vhost.
        dark_hosts = [
            {"host": h, "reason": reason}
            for h, d in host_dns
            if not is_ip_literal(h) and (reason := host_dark_reason(d))
        ]
        oauth_resource_metadata, oauth_implied_host, oauth_implied_path = extract_oauth_info(captures)
        protocol_version, protocol_version_source = extract_protocol_version(captures)
        records.append({
            "target_id": target_id,
            "host": host_dns[0][0] if host_dns else None,
            "port": captures[0]["port"],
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
            "modern_supported_versions": extract_modern_supported_versions(captures),
            "protocol_version": protocol_version,
            "protocol_version_source": protocol_version_source,
            # Recorded per target so a re-read can tell a real fallback from an
            # artifact of the offer: any protocol_version below this is the
            # server's ceiling, any value equal to it is a floor.
            "protocol_version_offered": config.MCP_OFFER_VERSION,
        })

    mcptext_only, bearer_mcp_only = soft_edge_diagnostics(grouped)
    log.info(
        "stage3 soft-edge diagnostics (human review, not asserted): "
        "MCPTEXT-only endpoint proofs=%d, BEARER_MCP-only auth=%d",
        mcptext_only, bearer_mcp_only)

    write_stage(output_path, records)
    return records
