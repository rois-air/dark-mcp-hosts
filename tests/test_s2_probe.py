import dns.resolver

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
    """plan: {(method, url): FakeResponse}. Records every call made."""

    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(("GET", url))
        return self._plan[("GET", url)]

    async def post(self, url, headers=None, json=None):
        self.calls.append(("POST", url))
        return self._plan[("POST", url)]


ALIVE_URL = "https://mcp.example.com:443/mcp"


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


def test_one_capture_line_per_attempt_including_miss(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)

    assert len(captures) == 2
    alive = next(c for c in captures if c["ip"] == "1.2.3.4")
    dark = next(c for c in captures if c["ip"] == "5.6.7.8")

    assert alive["host"] == "mcp.example.com"
    assert alive["path"] == "/mcp"
    assert alive["method"] == "GET"

    assert dark["host"] == "dead.example.com"
    assert dark["path"] is None
    assert dark["method"] is None


def test_high_tier_fixture_grades_high_and_stops_the_walk(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    alive = next(c for c in captures if c["ip"] == "1.2.3.4")

    assert alive["tier"] == "high"
    assert alive["layer_reached"] == "http"
    # early-exit: a high hit on the first path stops the walk - only one GET issued
    assert client.calls == [("GET", ALIVE_URL)]


def test_nxdomain_host_records_dns_layer_miss(tmp_path):
    resolver = _alive_resolver()
    client = _alive_client()

    out_path = _run(tmp_path, resolver, client)
    captures = read_jsonl(out_path)
    dark = next(c for c in captures if c["ip"] == "5.6.7.8")

    assert dark["layer_reached"] == "dns"
    assert dark["dns"]["status"] == "NXDOMAIN"
    assert dark["tier"] is None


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
    assert len(client.calls) == 1

    # Second run against the same captures file, fresh fakes that would fail
    # loudly (KeyError/empty plan) if a probe were reissued.
    resolver2 = FakeResolver({})
    client2 = FakeClient({})
    s2_probe.run(input_path=str(in_path), output_path=str(out_path), contact=CONTACT,
                 resolver=resolver2, client=client2, sleep_fn=NO_SLEEP)

    assert client2.calls == []
    captures = read_jsonl(str(out_path))
    assert len(captures) == 2  # unchanged - no duplicate lines added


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
