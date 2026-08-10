import asyncio
import json
import os

import dns.resolver
import httpx

from darkhosts import config
from darkhosts.stages import s2_probe
from darkhosts.util_io import append_jsonl, read_jsonl, write_stage

CONTACT = "you@example.org"

_T15_REFERENCE_DIR = os.path.join(
    os.path.dirname(__file__), "fixtures", "t15_reference")


async def NO_SLEEP(seconds):
    return None


class FakeResolver:
    """plan: {(name, rdtype): outcome}. outcome is a list of record strings
    (success) or an Exception instance (raised on every call)."""

    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    async def resolve(self, name, rdtype):
        self.calls.append((name, str(rdtype)))
        outcome = self._plan.get((name, str(rdtype)), dns.resolver.NXDOMAIN())
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class FakeStreamResponse:
    """status_code/headers plus either `body` (bytes, read via aiter_bytes)
    or `sse_lines` (raw SSE lines, read via aiter_lines). `hang` makes
    aiter_lines block forever once the fixed lines are exhausted, to
    exercise the read deadline. `lines_read` records how many lines were
    actually pulled, so a test can assert the reader stopped at the match
    instead of draining the rest of the stream."""

    def __init__(self, status_code, headers, body=b"", sse_lines=None, hang=False):
        self.status_code = status_code
        self.headers = headers
        self._body = body
        self._sse_lines = sse_lines or []
        self._hang = hang
        self.lines_read = 0
        # Never a redirect and nothing to close - only the real
        # httpx.MockTransport-backed redirect test exercises those.
        self.has_redirect_location = False
        self.next_request = None

    async def aiter_bytes(self):
        yield self._body

    async def aiter_lines(self):
        for line in self._sse_lines:
            self.lines_read += 1
            yield line
        if self._hang:
            await asyncio.Event().wait()

    async def aclose(self):
        pass


class _FakeRequest:
    def __init__(self, method, url, headers=None, json=None, extensions=None):
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.json = json
        self.extensions = extensions or {}


class FakeClient:
    """plan: {(method, url): FakeStreamResponse}. Records (method, url, host, sni)
    for every call so tests can assert the connection was pinned to the seed IP
    while the recorded hostname rode in via Host header + SNI, plus the full sent
    headers separately so Origin/MCP-Protocol-Version can be checked without
    disturbing the tuple-shaped `.calls` assertions. An unplanned url raises
    ConnectError (a dead seed IP), never KeyError - unless `default` is given,
    in which case an unplanned url gets that neutral response instead.

    Mirrors the two httpx.AsyncClient methods production code actually calls
    (build_request/send), not .stream() - production drives redirect hops
    itself via _send_with_redirects (T15) so every hop passes through the rate
    bucket, which needs the lower-level send() primitive real httpx exposes."""

    def __init__(self, plan, default=None):
        self._plan = plan
        self._default = default
        self.calls = []
        self.sent_headers = []
        self.sent_json = []

    def build_request(self, method, url, headers=None, json=None, extensions=None):
        return _FakeRequest(method, url, headers=headers, json=json, extensions=extensions)

    async def send(self, request, stream=True, follow_redirects=False):
        method, url = request.method, request.url
        headers = dict(request.headers or {})
        host = headers.get("Host")
        sni = (request.extensions or {}).get("sni_hostname")
        self.calls.append((method, url, host, sni))
        self.sent_headers.append((method, url, headers))
        self.sent_json.append((method, url, request.json))

        # T18: the modern-era probe is a POST at the SAME url as initialize, so
        # it needs a plan key of its own - keyed on ("MODERN", url) - or it
        # silently eats the response a test wrote for initialize. Unplanned but
        # reachable url => a plain 404 miss, which is what the overwhelming
        # majority of hosts answer and what makes the probe fall through to the
        # legacy ladder. An url with no plan at all still raises ConnectError,
        # so a dead seed IP stays dead on the modern probe too.
        if headers.get("Mcp-Method") == "server/discover":
            planned = self._plan.get(("MODERN", url))
            if planned is not None:
                return planned
            reachable = self._default is not None or any(k[1] == url for k in self._plan)
            if reachable:
                return FakeStreamResponse(404, {"content-type": "text/plain"},
                                          body=b"not found")
            raise httpx.ConnectError("connection refused")

        resp = self._plan.get((method, url), self._default)
        if resp is None:
            raise httpx.ConnectError("connection refused")
        return resp


# The connection is pinned to the seed IP (1.2.3.4); the name rides in Host+SNI.
ALIVE_URL = "https://1.2.3.4:443/mcp"


def _legacy_calls(client, prefix=""):
    """client.calls with the T18 modern-era probe filtered out, so a test can
    still pin the legacy POST/GET ladder exactly. The modern probe is a POST
    like any other on the wire - it is told apart by its Mcp-Method header, and
    it is still recorded in client.calls, never hidden."""
    return [call for call, (_, _, headers) in zip(client.calls, client.sent_headers)
            if headers.get("Mcp-Method") != "server/discover" and call[1].startswith(prefix)]


def _legacy_captures(captures, **match):
    """Captures from the legacy ladder only (method POST/GET), optionally
    filtered by exact field match - the modern probe now writes a MODERN capture
    at every path, ahead of them."""
    return [c for c in captures
            if c["method"] in ("POST", "GET")
            and all(c.get(k) == v for k, v in match.items())]


def _alive_resolver():
    return FakeResolver({
        ("mcp.example.com", "A"): ["1.2.3.4"],
        ("mcp.example.com", "AAAA"): dns.resolver.NoAnswer(),
        ("mcp.example.com", "CNAME"): dns.resolver.NoAnswer(),
        ("dead.example.com", "A"): dns.resolver.NXDOMAIN(),
        ("dead.example.com", "AAAA"): dns.resolver.NXDOMAIN(),
        ("dead.example.com", "CNAME"): dns.resolver.NXDOMAIN(),
    })


def _alive_response():
    # FastMCP-style fixture: headers alone grade high, regardless of body
    # content - so a big body still exercises the 2048-byte cap.
    big_body = b"x" * 3000
    return FakeStreamResponse(
        406,
        {"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2", "content-type": "application/json"},
        body=big_body,
    )


def _alive_client():
    # Under the T14 POST-first ladder, the first (and only, since it grades
    # high) request to an alive target is the POST initialize.
    return FakeClient({("POST", ALIVE_URL): _alive_response()})


def _target(authority, port=443, kind="name", connect_ips=None, paths=None):
    """T16 target shape, trimmed to the fields s2_probe actually reads
    (target_id/authority/port/kind/connect_ips/paths) - the full shape
    (sources/meta/ssl/aliases) is adapters.make_target's job, exercised in
    test_s1_seed.py; s2_probe never looks at those fields."""
    return {
        "target_id": f"{authority}:{port}",
        "authority": authority,
        "port": port,
        "kind": kind,
        "connect_ips": list(connect_ips or []),
        "paths": list(paths or []),
    }


def _seed_records():
    return [
        _target("mcp.example.com", connect_ips=["1.2.3.4"]),
        _target("dead.example.com", connect_ips=["5.6.7.8"]),
    ]


def _run(tmp_path, resolver, client, out_name="02_captures.jsonl"):
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / out_name
    write_stage(str(in_path), _seed_records())
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)
    return str(out_path)


def test_alive_probes_seed_ip_with_host_and_sni(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)

    alive = _legacy_captures(captures, ip="1.2.3.4")[0]
    assert alive["host"] == "mcp.example.com"
    assert alive["path"] == "/mcp"
    assert alive["method"] == "POST"

    # The connection was pinned to the seed IP, not the name's own resolution;
    # the name rode in via Host header + TLS SNI (reverse-proxy vhost routing).
    call = next(c for c in client.calls if c[1] == ALIVE_URL)
    assert call == ("POST", "https://1.2.3.4:443/mcp", "mcp.example.com", "mcp.example.com")


def test_high_tier_post_fixture_grades_high_and_stops_the_walk(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = _legacy_captures(captures, ip="1.2.3.4")[0]

    assert alive["tier"] == "high"
    assert alive["layer_reached"] == "http"
    # early-exit: a high hit on the first path's POST stops the walk - only one
    # request to the alive seed IP, and no GET fallback (POST didn't need one)
    alive_calls = _legacy_calls(client, "https://1.2.3.4:")
    assert alive_calls == [("POST", ALIVE_URL, "mcp.example.com", "mcp.example.com")]


def test_nxdomain_host_is_still_probed_at_seed_ip_and_dns_flagged(tmp_path):
    # A name that no longer resolves is no longer dropped pre-probe: we connect
    # to the seed IP anyway (Host-routed) to see if the vhost still serves, and
    # record the NXDOMAIN separately as the darkness signal.
    resolver = _alive_resolver()
    client = _alive_client()  # no plan for 5.6.7.8 -> ConnectError (dead seed IP)

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    dark = next(c for c in captures if c["ip"] == "5.6.7.8")

    assert dark["dns"]["status"] == "NXDOMAIN"  # forward-resolve: the name is dark
    assert dark["path"] == "/mcp"               # but it WAS probed at the seed IP
    assert dark["method"] == "MODERN"           # the modern-era probe leads now
    assert dark["layer_reached"] == "tcp"       # seed IP refused the connection
    assert dark["tier"] is None
    # a hard TCP failure short-circuits the path walk - ONE attempt in total,
    # so leading with the modern probe costs a dead host nothing: the legacy
    # POST is never issued at a port already proven shut.
    dark_calls = [c for c in client.calls if c[1].startswith("https://5.6.7.8:")]
    assert dark_calls == [("POST", "https://5.6.7.8:443/mcp", "dead.example.com", "dead.example.com")]
    assert _legacy_calls(client, "https://5.6.7.8:") == []


def test_body_snippet_capped_at_2048_bytes(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = _legacy_captures(captures, ip="1.2.3.4")[0]

    assert len(alive["body_snippet"]) == 2048


def test_headers_carried_verbatim(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = _legacy_captures(captures, ip="1.2.3.4")[0]

    assert alive["headers"] == {
        "mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2",
        "content-type": "application/json",
    }


def test_every_request_carries_origin_and_protocol_version(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()
    _run(tmp_path, resolver, client)

    method, url, headers = next(h for h in client.sent_headers
                                if h[1] == ALIVE_URL and "Mcp-Method" not in h[2])
    assert method == "POST"
    assert headers["Origin"] == "https://mcp.example.com"
    assert headers["MCP-Protocol-Version"] == config.MCP_OFFER_VERSION


def test_initialize_offers_the_newest_revision_that_has_a_handshake(tmp_path):
    """The offer decides what the version census can possibly measure. Offering
    an old revision makes every capable server answer with that old revision
    (measured: mcp-fingerprints P9-P14 against live TS-SDK 1.29.0 and FastMCP
    3.4.6), so the offer must be the newest revision that still HAS initialize -
    then any lower reply is the server's real ceiling."""
    resolver = _alive_resolver()
    client = _alive_client()
    _run(tmp_path, resolver, client)

    body = next(b for (m, u, b), (_, _, h) in zip(client.sent_json, client.sent_headers)
                if u == ALIVE_URL and m == "POST" and "Mcp-Method" not in h)
    assert body["method"] == "initialize"
    assert body["params"]["protocolVersion"] == config.MCP_OFFER_VERSION
    # 2026-07-28 removed initialize outright, so it is not offerable here; the
    # modern probe is what detects that era.
    assert config.MCP_OFFER_VERSION < config.MCP_LATEST_REVISION


def test_bare_ip_origin_uses_the_ip_itself(tmp_path):
    resolver = _alive_resolver()
    ip_url = "https://9.9.9.9:443/mcp"
    client = FakeClient({("POST", ip_url): _alive_response()})
    seed = [_target("9.9.9.9", kind="ip")]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    _, _, headers = next(h for h in client.sent_headers
                         if h[1] == ip_url and "Mcp-Method" not in h[2])
    assert headers["Origin"] == "https://9.9.9.9"


def test_post_returning_404_falls_back_to_get_at_the_same_url(tmp_path):
    resolver = _alive_resolver()
    client = FakeClient({
        ("POST", ALIVE_URL): FakeStreamResponse(
            404, {"content-type": "text/plain"}, body=b"not found"),
        ("GET", ALIVE_URL): _alive_response(),
    })

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    at_url = [c for c in captures if c["ip"] == "1.2.3.4" and c["path"] == "/mcp"]

    post_cap = next(c for c in at_url if c["method"] == "POST")
    get_cap = next(c for c in at_url if c["method"] == "GET")
    assert post_cap["http_status"] == 404
    assert get_cap["tier"] == "high"

    # both captures persisted, POST issued before the GET fallback, and the
    # high-tier GET stops the walk (no further paths tried)
    alive_calls = _legacy_calls(client, "https://1.2.3.4:")
    assert alive_calls == [
        ("POST", ALIVE_URL, "mcp.example.com", "mcp.example.com"),
        ("GET", ALIVE_URL, "mcp.example.com", "mcp.example.com"),
    ]


def test_post_returning_405_falls_back_to_get_at_the_same_url(tmp_path):
    resolver = _alive_resolver()
    client = FakeClient({
        ("POST", ALIVE_URL): FakeStreamResponse(
            405, {"content-type": "text/plain"}, body=b"method not allowed"),
        ("GET", ALIVE_URL): _alive_response(),
    })

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    at_url = [c for c in captures if c["ip"] == "1.2.3.4" and c["path"] == "/mcp"]

    post_cap = next(c for c in at_url if c["method"] == "POST")
    get_cap = next(c for c in at_url if c["method"] == "GET")
    assert post_cap["http_status"] == 405
    assert get_cap["tier"] == "high"

    # the fallback GET carries the same Origin/MCP-Protocol-Version headers
    _, _, get_headers = next(h for h in client.sent_headers if h[0] == "GET" and h[1] == ALIVE_URL)
    assert get_headers["Origin"] == "https://mcp.example.com"
    assert get_headers["MCP-Protocol-Version"] == config.MCP_OFFER_VERSION


def test_post_200_issues_no_get_fallback(tmp_path):
    resolver = _alive_resolver()
    client = FakeClient({
        ("POST", ALIVE_URL): FakeStreamResponse(
            200, {"content-type": "application/json"}, body=b'{"ok":true}'),
    })

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    at_url = [c for c in captures if c["ip"] == "1.2.3.4" and c["path"] == "/mcp"]

    assert [c["method"] for c in at_url] == ["MODERN", "POST"]
    assert not any(c[0] == "GET" for c in client.calls)


def test_sse_primer_skipped_and_stream_closed_without_draining(tmp_path):
    result_line = "data: " + json.dumps(
        {"jsonrpc": "2.0", "id": 1,
         "result": {"protocolVersion": "2025-03-26", "serverInfo": {"name": "x"}}})
    resp = FakeStreamResponse(
        200, {"content-type": "text/event-stream"},
        sse_lines=[
            "event: message", "data:", "",          # primer/keepalive: empty data
            "event: message", result_line, "",
            "data: SHOULD_NOT_BE_READ",              # sentinel past the match
        ])
    resolver = _alive_resolver()
    client = FakeClient({("POST", ALIVE_URL): resp})

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    cap = next(c for c in captures if c["ip"] == "1.2.3.4" and c["method"] == "POST")

    assert cap["tier"] == "high"
    # stopped right at the matching data: line - the sentinel was never read
    assert resp.lines_read == 5


def test_sse_reply_held_open_past_deadline_returns_partial_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SSE_READ_DEADLINE", 0.05)
    resp = FakeStreamResponse(
        200, {"content-type": "text/event-stream"},
        sse_lines=["event: message", "data:", ""], hang=True)
    resolver = _alive_resolver()
    client = FakeClient({("POST", ALIVE_URL): resp})

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    cap = next(c for c in captures if c["ip"] == "1.2.3.4" and c["method"] == "POST")

    # no matching JSON-RPC reply ever arrived, but the probe returns a real
    # capture instead of hanging or raising ReadTimeout with zero evidence
    assert cap["layer_reached"] == "http"
    assert cap["tier"] is None


def test_rerun_does_not_reissue_already_captured_probes(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), _seed_records())

    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)
    # alive seed: the modern probe (a plain 404 miss) then the high-tier POST,
    # which early-exits the walk. Dead seed: the modern probe alone - a
    # tcp-layer failure short-circuits before the legacy POST retries the same
    # shut port.
    assert len(client.calls) == 3

    # Second run against the same captures file, fresh fakes that would fail
    # loudly if a probe were reissued.
    resolver2 = FakeResolver({})
    client2 = FakeClient({})
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver2, client=client2, sleep_fn=NO_SLEEP)

    assert client2.calls == []
    captures = read_jsonl(str(out_path))
    assert len(captures) == 3  # unchanged - no duplicate lines added


def test_rerun_issues_missing_post_without_losing_prior_get_proof(tmp_path):
    # Simulate a capture file written by the pre-T14 probe: only a GET-high
    # capture exists for this host/path (the old ladder never POSTed a target
    # it already proved alive via GET). The new ladder must still issue - and
    # persist - the POST at that same URL, without disturbing the old proof.
    resolver = _alive_resolver()
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    seed = [_target("mcp.example.com", connect_ips=["1.2.3.4"])]
    write_stage(str(in_path), seed)

    prior_get = {
        "ip": "1.2.3.4", "port": 443, "host": "mcp.example.com", "path": "/mcp",
        "method": "GET", "layer_reached": "http",
        "dns": {"status": "OK", "a": ["1.2.3.4"], "aaaa": [], "cname_chain": []},
        "http_status": 406,
        "headers": {"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2"},
        "body_snippet": "x", "tier": "high", "error": None, "cert_valid": True,
        "observed_at": "2026-01-01T00:00:00+00:00",
    }
    append_jsonl(str(out_path), prior_get)

    client = FakeClient({
        ("POST", ALIVE_URL): FakeStreamResponse(
            200, {"content-type": "application/json"},
            body=b'{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"x"}}}'),
    })
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    captures = read_jsonl(str(out_path))
    at_url = [c for c in captures if c["ip"] == "1.2.3.4" and c["path"] == "/mcp"]
    methods = {c["method"] for c in at_url}
    # the old proof survives, the missing POST is filled in, and the modern
    # probe runs at that path too (it never ran when the file was written)
    assert methods == {"GET", "POST", "MODERN"}

    post_cap = next(c for c in at_url if c["method"] == "POST")
    get_cap = next(c for c in at_url if c["method"] == "GET")
    assert post_cap["tier"] == "high"   # new evidence: a real handshake
    assert get_cap["tier"] == "high"    # prior proof untouched

    # the GET wasn't reissued: the only calls are the modern probe and the
    # missing POST, both at that same url
    assert client.calls == [("POST", ALIVE_URL, "mcp.example.com", "mcp.example.com")] * 2
    assert _legacy_calls(client) == [("POST", ALIVE_URL, "mcp.example.com", "mcp.example.com")]


class RaisingClient:
    """Every request raises the given exception (simulates a verifying client
    rejecting a bad cert)."""

    def __init__(self, exc):
        self._exc = exc
        self.calls = []

    def build_request(self, method, url, headers=None, json=None, extensions=None):
        return _FakeRequest(method, url, headers=headers, json=json, extensions=extensions)

    async def send(self, request, stream=True, follow_redirects=False):
        self.calls.append((request.method, request.url))
        raise self._exc


def test_is_cert_error_detects_wrapped_ssl_error():
    inner = Exception("certificate verify failed: certificate has expired")
    outer = ConnectionError("connection failed")
    outer.__cause__ = inner
    assert s2_probe._is_cert_error(outer)
    assert not s2_probe._is_cert_error(ConnectionError("connection refused"))


def test_cert_error_retries_insecure_and_captures_alive_bad_cert(tmp_path):
    resolver = _alive_resolver()
    cert_exc = ConnectionError("certificate verify failed: certificate has expired")
    secure = RaisingClient(cert_exc)
    insecure = _alive_client()  # the non-verifying retry succeeds

    # single alive seed, so the only secure attempt is the one we assert on
    seed = [_target("mcp.example.com", connect_ips=["1.2.3.4"])]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=secure, insecure_client=insecure,
                 sleep_fn=NO_SLEEP)

    alive = next(c for c in read_jsonl(str(out_path)) if c["ip"] == "1.2.3.4")
    assert alive["layer_reached"] == "http"
    assert alive["cert_valid"] is False
    # verifying client tried first on each of the two logical probes (the
    # modern-era one, then initialize); both fell back to the insecure retry
    assert secure.calls == [("POST", ALIVE_URL), ("POST", ALIVE_URL)]


def test_bare_ip_seed_probed_directly_without_resolving(tmp_path):
    # A seed with no hostname falls back to the IP as its candidate. It must be
    # probed straight against the IP (no forward-resolve, which would NXDOMAIN
    # the IP-as-name and drop it) and carry no Host/SNI override.
    resolver = _alive_resolver()
    ip_url = "https://9.9.9.9:443/mcp"
    client = FakeClient({("POST", ip_url): _alive_response()})
    seed = [_target("9.9.9.9", kind="ip")]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    cap = _legacy_captures(read_jsonl(str(out_path)), ip="9.9.9.9")[0]
    assert cap["host"] == "9.9.9.9"
    assert cap["tier"] == "high"
    assert cap["dns"]["status"] == "LITERAL"        # never forward-resolved
    assert ("9.9.9.9", "A") not in resolver.calls   # the IP was not looked up
    # probed directly at the IP, with no Host/SNI (nothing to vhost-route) -
    # twice: the modern probe, then initialize
    assert client.calls == [("POST", ip_url, None, None)] * 2


def test_missing_contact_raises_before_any_probe(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()
    in_path = tmp_path / "01_seed.json"
    write_stage(str(in_path), _seed_records())

    try:
        s2_probe.run(input_path=str(in_path), output_path=str(tmp_path / "out.jsonl"),
                      contact=None, resolver=resolver, client=client, sleep_fn=NO_SLEEP)
        assert False, "expected ValueError"
    except ValueError:
        pass

    assert client.calls == []


# ---- T15/T16 -----------------------------------------------------------

def test_connect_ips_tried_in_order_stopping_at_first_non_tcp_failure(tmp_path, monkeypatch):
    # connect_ips (T16) replaces the old per-name candidate-host list: several
    # REAL addresses historically seen serving one name, tried in order and
    # advanced past only on a hard TCP failure (a different real IP says
    # nothing about the next one). The first address that even answers - any
    # signal or a plain miss, not just a hard failure - is this target's
    # answer; the walk never tries a third address once a second one replies.
    monkeypatch.setattr(s2_probe, "PRIMARY_PATHS", ["/mcp"])
    neutral = FakeStreamResponse(200, {"content-type": "text/plain"}, body=b"hi")
    client = FakeClient({("POST", "https://2.2.2.2:443/mcp"): neutral})  # 1.1.1.1: unplanned -> ConnectError
    resolver = _alive_resolver()
    seed = [_target("mcp.example.com", connect_ips=["1.1.1.1", "2.2.2.2"])]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    calls = list(client.calls)
    # 1.1.1.1 hard-fails on the modern probe and is advanced past without a
    # second attempt; 2.2.2.2 answers, so it sees the modern probe and then
    # initialize.
    assert [c[1] for c in calls] == ["https://1.1.1.1:443/mcp",
                                     "https://2.2.2.2:443/mcp",
                                     "https://2.2.2.2:443/mcp"]
    # both addresses carry the same Host/SNI - it's one target's name, not two
    assert calls[0][2] == calls[1][2] == "mcp.example.com"


def test_hard_tcp_failure_advances_through_every_connect_ip_once_each(tmp_path):
    # Every connect_ips address hard-fails: the walk advances through all of
    # them (one path attempt each - a hard TCP failure short-circuits the
    # rest of that address's own path walk immediately), never re-trying an
    # address and never falling back to the bare authority once real
    # addresses are exhausted.
    resolver = _alive_resolver()
    client = FakeClient({})  # no plan at all -> every call is ConnectError
    seed = [_target("mcp.example.com", connect_ips=["1.1.1.1", "2.2.2.2"])]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    calls = [c[1] for c in client.calls]
    assert calls == ["https://1.1.1.1:443/mcp", "https://2.2.2.2:443/mcp"]


def test_legacy_paths_run_only_when_the_target_already_shows_a_signal(tmp_path, monkeypatch):
    monkeypatch.setattr(s2_probe, "PRIMARY_PATHS", ["/mcp"])
    monkeypatch.setattr(s2_probe, "LEGACY_PATHS", ["/sse"])

    # A medium-tier CORS signal on the primary path (no high tier, no tcp
    # failure) - this is exactly the case the legacy branch is gated on.
    signal_resp = FakeStreamResponse(
        200, {"access-control-expose-headers": "Mcp-Session-Id",
              "content-type": "text/plain"}, body=b"hi")
    legacy_resp = FakeStreamResponse(200, {"content-type": "text/plain"}, body=b"hi")
    client = FakeClient({
        ("POST", "https://1.2.3.4:443/mcp"): signal_resp,
        ("POST", "https://1.2.3.4:443/sse"): legacy_resp,
    })
    resolver = _alive_resolver()
    out_path = _run(tmp_path, resolver, client)
    calls = [c[1] for c in client.calls if c[1].startswith("https://1.2.3.4:")]
    assert "https://1.2.3.4:443/sse" in calls


def test_legacy_paths_skipped_when_the_target_shows_no_signal_at_all(tmp_path, monkeypatch):
    monkeypatch.setattr(s2_probe, "PRIMARY_PATHS", ["/mcp"])
    monkeypatch.setattr(s2_probe, "LEGACY_PATHS", ["/sse"])

    plain_resp = FakeStreamResponse(200, {"content-type": "text/plain"}, body=b"hi")
    client = FakeClient({("POST", "https://1.2.3.4:443/mcp"): plain_resp})
    resolver = _alive_resolver()
    out_path = _run(tmp_path, resolver, client)
    calls = [c[1] for c in client.calls if c[1].startswith("https://1.2.3.4:")]
    assert "https://1.2.3.4:443/sse" not in calls


def test_oauth_harvested_path_is_probed_for_this_target_only(tmp_path, monkeypatch):
    monkeypatch.setattr(s2_probe, "PRIMARY_PATHS", ["/mcp"])
    monkeypatch.setattr(s2_probe, "LEGACY_PATHS", [])

    challenge = FakeStreamResponse(
        401,
        {"www-authenticate": ('Bearer resource_metadata='
                               '"https://mcp.example.com/.well-known/'
                               'oauth-protected-resource/api/other"'),
         "content-type": "text/plain"},
        body=b"unauthorized",
    )
    harvested_hit = FakeStreamResponse(
        406, {"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2",
              "content-type": "application/json"}, body=b"{}",
    )
    client = FakeClient({
        ("POST", "https://1.2.3.4:443/mcp"): challenge,
        ("POST", "https://1.2.3.4:443/api/other"): harvested_hit,
    })
    resolver = _alive_resolver()
    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)

    harvested = _legacy_captures(captures, path="/api/other")[0]
    assert harvested["tier"] == "high"

    # a second, unrelated seed never gets the harvested path probed for it
    other_seed_out = tmp_path / "other_out.jsonl"
    other_resolver = FakeResolver({
        ("mcp2.example.com", "A"): ["2.2.2.2"],
        ("mcp2.example.com", "AAAA"): dns.resolver.NoAnswer(),
        ("mcp2.example.com", "CNAME"): dns.resolver.NoAnswer(),
    })
    other_client = FakeClient({
        ("POST", "https://2.2.2.2:443/mcp"): FakeStreamResponse(
            200, {"content-type": "text/plain"}, body=b"hi"),
    })
    in_path2 = tmp_path / "01_seed_other.json"
    seed2 = [_target("mcp2.example.com", connect_ips=["2.2.2.2"])]
    write_stage(str(in_path2), seed2)
    s2_probe.run(input_path=str(in_path2), output_path=str(other_seed_out), contact=CONTACT,
                 resolver=other_resolver, client=other_client, sleep_fn=NO_SLEEP)
    assert not any(c[1].endswith("/api/other") for c in other_client.calls)


def test_redirect_hops_are_bounded_and_each_one_throttled(tmp_path, monkeypatch):
    # A host that redirects forever: the walk must stop at config.MAX_REDIRECTS
    # hops (not loop forever), and every hop - not just the first request of
    # the chain - must pass through the rate bucket, since httpx's own
    # follow_redirects issues the extra hops from inside a single send() call
    # with no hook to throttle them. A single trimmed path and a hostname-less
    # (bare-IP-only) seed keep this to exactly one candidate host/path, so the
    # hop count below is the WHOLE walk, not one path's contribution to it.
    monkeypatch.setattr(s2_probe, "PRIMARY_PATHS", ["/mcp"])
    seed = [_target("1.2.3.4", kind="ip")]
    requested = []

    def handler(request):
        requested.append(str(request.url))
        return httpx.Response(302, headers={"Location": f"https://1.2.3.4/mcp?n={len(requested)}"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    created_buckets = []

    class CountingBucket(s2_probe.TokenBucket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, sleep_fn=NO_SLEEP, **kwargs)
            self.enters = 0
            created_buckets.append(self)

        async def __aenter__(self):
            self.enters += 1
            return await super().__aenter__()

    monkeypatch.setattr(s2_probe, "TokenBucket", CountingBucket)

    resolver = _alive_resolver()
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    # config.MAX_REDIRECTS hops past the first request, then stop - never an
    # unbounded chase even though the server never stops redirecting.
    # ...per logical probe, and this path issues two of them (the modern-era
    # probe, then initialize) - each chases and each stops at the bound.
    assert len(requested) == 2 * (config.MAX_REDIRECTS + 1)
    # one bucket acquire per hop actually sent on the wire, not one per
    # logical probe call.
    assert created_buckets[0].enters >= config.MAX_REDIRECTS + 1

    cap = next(c for c in read_jsonl(str(out_path)) if c["ip"] == "1.2.3.4")
    assert cap["http_status"] == 302  # the final (still-redirecting) response is what's recorded


def test_probe_follows_a_redirect_and_records_the_final_response(tmp_path):
    seed = [_target("mcp.example.com", connect_ips=["1.2.3.4"])]
    requested = []

    def handler(request):
        requested.append(str(request.url))
        if len(requested) == 1:
            return httpx.Response(
                301, headers={"Location": "https://mcp-moved.example.com/mcp"})
        return httpx.Response(
            406, headers={"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2",
                          "content-type": "application/json"}, content=b"{}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                follow_redirects=True, max_redirects=config.MAX_REDIRECTS)
    # The redirect target must resolve to a PUBLIC address, or the cross-host
    # vet (T15 SSRF/dangling guard) correctly refuses to follow it.
    resolver = FakeResolver({
        ("mcp.example.com", "A"): ["1.2.3.4"],
        ("mcp.example.com", "AAAA"): dns.resolver.NoAnswer(),
        ("mcp.example.com", "CNAME"): dns.resolver.NoAnswer(),
        ("mcp-moved.example.com", "A"): ["5.6.7.8"],
        ("mcp-moved.example.com", "AAAA"): dns.resolver.NoAnswer(),
        ("mcp-moved.example.com", "CNAME"): dns.resolver.NoAnswer(),
    })
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    captures = read_jsonl(str(out_path))
    cap = _legacy_captures(captures, ip="1.2.3.4")[0]
    # httpx omits the default :443 port when rendering the url as a string. The
    # hop pair repeats because two logical probes are issued at this path: the
    # modern-era probe first, then initialize.
    assert requested == ["https://1.2.3.4/mcp",           # modern probe
                         "https://mcp-moved.example.com/mcp",   # its 301, followed
                         "https://1.2.3.4/mcp"]           # then initialize
    assert cap["http_status"] == 406       # the final response, not the 301
    assert cap["tier"] == "high"


def test_redirect_to_dangling_host_is_recorded_as_candidate_not_followed(tmp_path):
    # A live, registered host that 301s to a host which no longer resolves: the
    # probe must NOT chase the dead hop, and must surface the dangling target as
    # its own takeover candidate - it is reachable ONLY via this redirect, so
    # the seed-authority darkness test would otherwise never see it (T15 gap).
    seed = [_target("mcp.example.com", connect_ips=["1.2.3.4"])]
    requested = []

    def handler(request):
        requested.append(str(request.url))
        return httpx.Response(301, headers={"Location": "https://gone.example.com/mcp"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    resolver = FakeResolver({          # gone.example.com defaults to NXDOMAIN
        ("mcp.example.com", "A"): ["1.2.3.4"],
        ("mcp.example.com", "AAAA"): dns.resolver.NoAnswer(),
        ("mcp.example.com", "CNAME"): dns.resolver.NoAnswer(),
    })
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    assert all("gone.example.com" not in u for u in requested)  # dead hop never chased
    caps = read_jsonl(str(out_path))
    dangling = next(c for c in caps if c["host"] == "gone.example.com")
    assert dangling["method"] == "REDIRECT"
    assert dangling["dns"]["status"] == "NXDOMAIN"
    assert dangling["reached_via_redirect_from"] == "mcp.example.com:443"


def test_redirect_to_internal_address_is_blocked(tmp_path):
    # SSRF guard: a census host 302s the probe at the cloud-metadata address.
    # The probe must refuse to follow it and must not emit it as a candidate.
    seed = [_target("mcp.example.com", connect_ips=["1.2.3.4"])]
    requested = []

    def handler(request):
        requested.append(str(request.url))
        return httpx.Response(
            302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    resolver = _alive_resolver()
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    assert all("169.254" not in u for u in requested)      # never followed
    caps = read_jsonl(str(out_path))
    assert all("169.254" not in (c.get("host") or "") for c in caps)  # not a candidate


# ---- T22/T18: the Origin retry ------------------------------------------

class OriginValidatingClient(FakeClient):
    """A server with DNS-rebinding protection and no configured allow-list: it
    rejects EVERY request carrying an Origin with a flat 403, before any
    protocol logic runs, and answers the plan normally otherwise. Both SDK
    families that implement the check say "Invalid Origin header" (measured
    against the 2026-07-28 testbed, on both protocol eras)."""

    def __init__(self, plan, body=b"Invalid Origin header", default=None):
        super().__init__(plan, default=default)
        self._reject_body = body

    async def send(self, request, stream=True, follow_redirects=False):
        headers = dict(request.headers or {})
        if "Origin" not in headers:
            return await super().send(request, stream=stream,
                                      follow_redirects=follow_redirects)
        self.calls.append((request.method, request.url, headers.get("Host"),
                           (request.extensions or {}).get("sni_hostname")))
        self.sent_headers.append((request.method, request.url, headers))
        self.sent_json.append((request.method, request.url, request.json))
        return FakeStreamResponse(403, {"content-type": "text/plain"},
                                  body=self._reject_body)


def _at_url(client, url=ALIVE_URL, method=None):
    """Legacy-ladder requests to one url, in order (the modern probe excluded)."""
    return [h for h in client.sent_headers
            if h[1] == url and "Mcp-Method" not in h[2] and (method is None or h[0] == method)]


def test_origin_rejection_is_retried_once_without_the_header(tmp_path):
    """An Origin-validating server 403s before any protocol logic, so the reply
    carries no MCP evidence and the target would classify NOT_MCP_UNVERIFIED - a
    live MCP server made invisible by a header we send deliberately. One retry
    without it recovers the evidence, so the CORS hint (which needs the header)
    and reaching these servers stop being a trade-off."""
    resolver = _alive_resolver()
    client = OriginValidatingClient({("POST", ALIVE_URL): _alive_response()})

    out_path = _run(tmp_path, resolver, client)
    post = _legacy_captures(read_jsonl(out_path), ip="1.2.3.4")[0]

    # the retry's reply is what gets recorded, not the evidence-free 403
    assert post["http_status"] == 406
    assert post["tier"] == "high"

    # exactly two attempts, and the second is the first minus Origin only
    sent = _at_url(client)
    assert [("Origin" in h[2]) for h in sent] == [True, False]
    first, retry = sent[0][2], sent[1][2]
    assert {k: v for k, v in first.items() if k != "Origin"} == retry
    # nothing about the request was weakened to get through
    assert retry["User-Agent"] == config.user_agent_for(CONTACT)
    assert retry["MCP-Protocol-Version"] == config.MCP_OFFER_VERSION


def test_cdn_403_naming_the_origin_server_is_not_retried(tmp_path):
    """The marker must stay narrow. CDN and reverse-proxy error pages say
    "origin" constantly, and matching the bare word would spend a second request
    on every CDN 403 in the census for nothing."""
    resolver = _alive_resolver()
    client = OriginValidatingClient(
        {("POST", ALIVE_URL): _alive_response()},
        body=b"Error 521: the origin web server is unreachable")

    out_path = _run(tmp_path, resolver, client)
    post = _legacy_captures(read_jsonl(out_path), ip="1.2.3.4")[0]

    assert post["http_status"] == 403
    assert len(_at_url(client)) == 1


def test_origin_retry_is_bounded_to_one_extra_request(tmp_path):
    """The retry cannot recurse: it carries no Origin, so it can never
    re-trigger the condition, however the server answers it."""
    resolver = _alive_resolver()
    # the retry gets a plain 404, i.e. the server keeps refusing us - just not
    # over the Origin any more
    client = OriginValidatingClient(
        {}, default=FakeStreamResponse(404, {"content-type": "text/plain"}, body=b"nope"))

    out_path = _run(tmp_path, resolver, client)
    # two attempts for the POST, two for the 404-triggered GET fallback: one
    # retry per logical request, never a chain
    assert len(_at_url(client, method="POST")) == 2
    assert len(_at_url(client, method="GET")) == 2
    assert read_jsonl(out_path)          # a capture was still written


# ---- T18: modern-era probe ----------------------------------------------

def test_modern_probe_has_no_gate_and_always_runs(tmp_path):
    """The probe is ungated: it must be issued on every probed path, and it must
    be issued FIRST - a 2026-07-28 server has no initialize to answer, so a
    ladder that leads with initialize cannot see one."""
    assert not hasattr(config, "MODERN_PROBE_ENABLED")
    resolver = _alive_resolver()
    client = _alive_client()
    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)

    assert any(c["method"] == "MODERN" for c in captures)
    by_path = {}
    for c in captures:
        by_path.setdefault((c["ip"], c["path"]), []).append(c["method"])
    for methods in by_path.values():
        assert methods[0] == "MODERN", methods


def test_modern_probe_recognises_mandated_error_and_stops_the_walk(tmp_path):
    resolver = _alive_resolver()
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1,
        "error": {"code": -32022, "message": "Unsupported protocol version",
                  "data": {"supported": ["2025-11-25", "2025-03-26"]}},
    }).encode()
    client = FakeClient({
        ("MODERN", ALIVE_URL): FakeStreamResponse(
            400, {"content-type": "application/json"}, body=body),
    })

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    modern = next(c for c in captures if c["ip"] == "1.2.3.4" and c["method"] == "MODERN")

    assert modern["tier"] == "high"
    assert modern["supported_versions"] == ["2025-11-25", "2025-03-26"]
    # proven by the modern probe alone: the legacy ladder never runs, and no
    # further path is tried
    assert [c["method"] for c in captures if c["ip"] == "1.2.3.4"] == ["MODERN"]

    _, _, sent_json = next(j for j in client.sent_json if j[1] == ALIVE_URL)
    # never tools/call, resources/read, prompts/get - and no longer `ping`,
    # which this revision removed entirely
    assert sent_json["method"] == "server/discover"
    assert sent_json["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] == (
        config.MCP_LATEST_REVISION)


# The exact 200 body a live 2026-07-28 server (python-sdk v2 / mcp 2.0.0,
# mcp-research/experiments/mcp-fingerprints/testmcp-2026) returns for the
# probe's server/discover. Kept literal on purpose: the shapes the classifier
# now keys on are `resultType`, `supportedVersions` and the RELOCATED
# serverInfo, none of which the old HANDSHAKE check could see.
MODERN_DISCOVER_200_BODY = json.dumps({
    "jsonrpc": "2.0", "id": 1,
    "result": {
        "cacheScope": "private",
        "capabilities": {"tools": {}},
        "resultType": "complete",
        "supportedVersions": ["2026-07-28"],
        "ttlMs": 0,
        "_meta": {"io.modelcontextprotocol/serverInfo": {
            "name": "graveyard-testbed-2026", "version": ""}},
    },
})


def test_modern_probe_recognises_discover_success_and_stops_the_walk(tmp_path):
    """The success path, which is the STRONGER evidence: a legitimate
    server/discover that a compliant modern server simply answers."""
    resolver = _alive_resolver()
    client = FakeClient({
        ("MODERN", ALIVE_URL): FakeStreamResponse(
            200, {"content-type": "application/json"},
            body=MODERN_DISCOVER_200_BODY.encode()),
    })

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    modern = next(c for c in captures if c["ip"] == "1.2.3.4" and c["method"] == "MODERN")

    assert modern["tier"] == "high"
    assert modern["supported_versions"] == ["2026-07-28"]
    # the legacy ladder never runs, and no further path is tried
    assert [c["method"] for c in captures if c["ip"] == "1.2.3.4"] == ["MODERN"]


def test_modern_probe_sends_the_complete_meta_envelope_and_no_origin(tmp_path):
    """params._meta MUST carry protocolVersion AND clientCapabilities
    (RequestMetaObject.required); omitting the latter draws -32602 before the
    version is ever examined, which is what made the old probe useless. And NO
    Origin: measured to draw a flat `403 Invalid Origin header` from a modern
    server with DNS-rebinding protection and no allow-list, before any protocol
    logic - the legacy POST/GET probes keep theirs deliberately."""
    resolver = _alive_resolver()
    client = FakeClient({
        ("MODERN", ALIVE_URL): FakeStreamResponse(
            200, {"content-type": "application/json"},
            body=MODERN_DISCOVER_200_BODY.encode()),
    })

    _run(tmp_path, resolver, client)

    _, _, sent_json = next(j for j in client.sent_json if j[1] == ALIVE_URL)
    meta = sent_json["params"]["_meta"]
    assert meta["io.modelcontextprotocol/protocolVersion"] == config.MCP_LATEST_REVISION
    assert meta["io.modelcontextprotocol/clientCapabilities"] == {}
    assert meta["io.modelcontextprotocol/clientInfo"]["name"] == "dark-mcp-hosts"

    _, _, sent_headers = next(h for h in client.sent_headers if h[1] == ALIVE_URL)
    assert sent_headers["Mcp-Method"] == "server/discover"
    assert sent_headers["MCP-Protocol-Version"] == config.MCP_LATEST_REVISION
    assert "Origin" not in sent_headers
    assert not any(k.lower() == "origin" for k in sent_headers)
    # the identifying research User-Agent is never weakened
    assert sent_headers["User-Agent"] == config.user_agent_for(CONTACT)


def test_modern_probe_plain_404_falls_back_to_legacy_initialize(tmp_path):
    resolver = _alive_resolver()
    client = FakeClient({
        ("POST", ALIVE_URL): FakeStreamResponse(
            404, {"content-type": "text/plain"}, body=b"not found"),
    })

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    at_url = [c for c in captures if c["ip"] == "1.2.3.4" and c["path"] == "/mcp"]
    methods = [c["method"] for c in at_url]

    assert methods[0] == "MODERN"           # modern probe ran first
    modern_cap = next(c for c in at_url if c["method"] == "MODERN")
    assert modern_cap["tier"] is None        # no JSON-RPC body -> no evidence
    assert "POST" in methods                 # legacy initialize still attempted


def test_trimmed_path_list_cuts_projected_request_volume_by_30_percent():
    # T15 acceptance criterion: "WHEN the full walk re-runs, THEN total
    # request volume falls by at least 30% relative to the 58,448-capture
    # baseline." volume_projection.json is a committed, reproducible replay
    # of the actual walk decision (see tests/fixtures/t15_reference/README.md)
    # over real per-(host,path) evidence recorded in the frozen census - not
    # a proxy ratio over how much the deprioritized paths cost in the OLD
    # walk, which doesn't account for the per-host signal gate still firing
    # on hosts that show a low/medium (not just high) signal.
    projection = json.load(
        open(os.path.join(_T15_REFERENCE_DIR, "volume_projection.json")))
    assert projection["reduction"] >= 0.30
    assert projection["projected_total_requests"] < projection["baseline_total_requests"]
