import dns.resolver
import httpx

from darkhosts.stages import s2_probe
from darkhosts.util_io import read_jsonl, write_stage

CONTACT = "you@example.org"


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


class FakeResponse:
    def __init__(self, status_code, headers, content):
        self.status_code = status_code
        self.headers = headers
        self.content = content


class FakeClient:
    """plan: {(method, url): FakeResponse}. Records (method, url, host, sni) for
    every call so tests can assert the connection was pinned to the seed IP while
    the recorded hostname rode in via Host header + SNI. An unplanned url raises
    ConnectError (a dead seed IP), never KeyError."""

    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    def _resp(self, method, url, headers, extensions):
        host = (headers or {}).get("Host")
        sni = (extensions or {}).get("sni_hostname")
        self.calls.append((method, url, host, sni))
        try:
            return self._plan[(method, url)]
        except KeyError:
            raise httpx.ConnectError("connection refused")

    async def get(self, url, headers=None, extensions=None):
        return self._resp("GET", url, headers, extensions)

    async def post(self, url, headers=None, json=None, extensions=None):
        return self._resp("POST", url, headers, extensions)


# The connection is pinned to the seed IP (1.2.3.4); the name rides in Host+SNI.
ALIVE_URL = "https://1.2.3.4:443/mcp"


def _alive_resolver():
    return FakeResolver({
        ("mcp.example.com", "A"): ["1.2.3.4"],
        ("mcp.example.com", "AAAA"): dns.resolver.NoAnswer(),
        ("mcp.example.com", "CNAME"): dns.resolver.NoAnswer(),
        ("dead.example.com", "A"): dns.resolver.NXDOMAIN(),
        ("dead.example.com", "AAAA"): dns.resolver.NXDOMAIN(),
        ("dead.example.com", "CNAME"): dns.resolver.NXDOMAIN(),
    })


def _alive_client():
    big_body = b"x" * 3000
    return FakeClient({
        ("GET", ALIVE_URL): FakeResponse(
            406,
            {"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2", "content-type": "application/json"},
            big_body,
        ),
    })


def _seed_records():
    return [
        {"ip": "1.2.3.4", "port": 443, "hostnames": ["mcp.example.com"], "ssl": {},
         "baseline_evidence": "medium: banner session-id leak"},
        {"ip": "5.6.7.8", "port": 443, "hostnames": ["dead.example.com"], "ssl": {},
         "baseline_evidence": "medium: banner session-id leak"},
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

    alive = next(c for c in captures if c["ip"] == "1.2.3.4")
    assert alive["host"] == "mcp.example.com"
    assert alive["path"] == "/mcp"
    assert alive["method"] == "GET"

    # The connection was pinned to the seed IP, not the name's own resolution;
    # the name rode in via Host header + TLS SNI (reverse-proxy vhost routing).
    call = next(c for c in client.calls if c[1] == ALIVE_URL)
    assert call == ("GET", "https://1.2.3.4:443/mcp", "mcp.example.com", "mcp.example.com")


def test_high_tier_fixture_grades_high_and_stops_the_walk(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = next(c for c in captures if c["ip"] == "1.2.3.4")

    assert alive["tier"] == "high"
    assert alive["layer_reached"] == "http"
    # early-exit: a high hit on the first path stops the walk - only one request
    # to the alive seed IP
    alive_calls = [c for c in client.calls if c[1].startswith("https://1.2.3.4:")]
    assert alive_calls == [("GET", ALIVE_URL, "mcp.example.com", "mcp.example.com")]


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
    assert dark["layer_reached"] == "tcp"       # seed IP refused the connection
    assert dark["tier"] is None
    # a hard TCP failure short-circuits the path walk - only one attempt made
    dark_calls = [c for c in client.calls if c[1].startswith("https://5.6.7.8:")]
    assert dark_calls == [("GET", "https://5.6.7.8:443/mcp", "dead.example.com", "dead.example.com")]


def test_body_snippet_capped_at_2048_bytes(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = next(c for c in captures if c["ip"] == "1.2.3.4")

    assert len(alive["body_snippet"]) == 2048


def test_headers_carried_verbatim(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = next(c for c in captures if c["ip"] == "1.2.3.4")

    assert alive["headers"] == {
        "mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2",
        "content-type": "application/json",
    }


def test_rerun_does_not_reissue_already_captured_probes(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), _seed_records())

    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)
    # one request to the alive seed (high-tier early-exit) + one to the dead seed
    # (tcp failure short-circuits its walk)
    assert len(client.calls) == 2

    # Second run against the same captures file, fresh fakes that would fail
    # loudly if a probe were reissued.
    resolver2 = FakeResolver({})
    client2 = FakeClient({})
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver2, client=client2, sleep_fn=NO_SLEEP)

    assert client2.calls == []
    captures = read_jsonl(str(out_path))
    assert len(captures) == 2  # unchanged - no duplicate lines added


class RaisingClient:
    """Every request raises the given exception (simulates a verifying client
    rejecting a bad cert)."""

    def __init__(self, exc):
        self._exc = exc
        self.calls = []

    async def get(self, url, headers=None, extensions=None):
        self.calls.append(("GET", url))
        raise self._exc

    async def post(self, url, headers=None, json=None, extensions=None):
        self.calls.append(("POST", url))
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
    seed = [{"ip": "1.2.3.4", "port": 443, "hostnames": ["mcp.example.com"], "ssl": {},
             "baseline_evidence": "medium: banner session-id leak"}]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=secure, insecure_client=insecure,
                 sleep_fn=NO_SLEEP)

    alive = next(c for c in read_jsonl(str(out_path)) if c["ip"] == "1.2.3.4")
    assert alive["layer_reached"] == "http"
    assert alive["cert_valid"] is False
    assert secure.calls == [("GET", ALIVE_URL)]  # verifying client was tried first


def test_bare_ip_seed_probed_directly_without_resolving(tmp_path):
    # A seed with no hostname falls back to the IP as its candidate. It must be
    # probed straight against the IP (no forward-resolve, which would NXDOMAIN
    # the IP-as-name and drop it) and carry no Host/SNI override.
    resolver = _alive_resolver()
    ip_url = "https://9.9.9.9:443/mcp"
    client = FakeClient({
        ("GET", ip_url): FakeResponse(
            406, {"mcp-session-id": "8db85e5c7d254f7cbfe0c3bca112a3b2"}, b"x"),
    })
    seed = [{"ip": "9.9.9.9", "port": 443, "hostnames": [], "ssl": {},
             "baseline_evidence": "medium: banner session-id leak"}]
    in_path = tmp_path / "01_seed.json"
    out_path = tmp_path / "02_captures.jsonl"
    write_stage(str(in_path), seed)
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver, client=client, sleep_fn=NO_SLEEP)

    cap = next(c for c in read_jsonl(str(out_path)) if c["ip"] == "9.9.9.9")
    assert cap["host"] == "9.9.9.9"
    assert cap["tier"] == "high"
    assert cap["dns"]["status"] == "LITERAL"        # never forward-resolved
    assert ("9.9.9.9", "A") not in resolver.calls   # the IP was not looked up
    # probed directly at the IP, with no Host/SNI (nothing to vhost-route)
    assert client.calls == [("GET", ip_url, None, None)]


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
