from darkhosts.stages import s4_takeover
from darkhosts.util_io import append_jsonl, read_stage, write_stage

CONTACT = "you@example.org"

BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}


class FakeResponse:
    def __init__(self, status_code, content=b""):
        self.status_code = status_code
        self.content = content


class FakeClient:
    """plan: {url: FakeResponse}. Raises loudly on any unplanned GET."""

    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        return self._plan[url]


def _capture(ip, port, host, dns):
    return {
        "ip": ip, "port": port, "host": host, "path": None, "method": None,
        "layer_reached": "dns", "dns": dns, "http_status": None, "headers": {},
        "body_snippet": "", "tier": None, "error": None,
        "observed_at": "2026-01-01T00:00:00+00:00",
    }


def _state(ip, port, status, hosts):
    return {
        "ip": ip, "port": port, "resolution_status": status,
        "evidence": {"reason": "test", "hosts": hosts},
    }


def _setup(tmp_path, state_records, captures):
    state_path = tmp_path / "03_state.json"
    captures_path = tmp_path / "02_captures.jsonl"
    write_stage(str(state_path), state_records)
    for c in captures:
        append_jsonl(str(captures_path), c)
    return state_path, captures_path


def _run(tmp_path, state_path, captures_path, client):
    output_path = tmp_path / "04_verdicts.json"
    s4_takeover.run(input_path=str(state_path), captures_path=str(captures_path),
                     output_path=str(output_path), contact=CONTACT, client=client,
                     rdap_bootstrap=BOOTSTRAP)
    return read_stage(str(output_path))


def test_rdap_unregistered_takes_priority(tmp_path):
    state = [_state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"])]
    captures = [_capture("10.0.0.1", 443, "ghost.example.com",
                          {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example.com": FakeResponse(404),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["ip"] == "10.0.0.1")["verdict"]
    assert v == {"takeoverable": True, "method": "RDAP_UNREGISTERED",
                 "platform": None, "confidence": "high", "review": False}


def test_dangling_cname_confirmed_by_body(tmp_path):
    state = [_state("10.0.0.2", 443, "DANGLING_CNAME", ["old.example2.com"])]
    captures = [_capture("10.0.0.2", 443, "old.example2.com", {
        "status": "NXDOMAIN", "a": [], "aaaa": [],
        "cname_chain": ["ghostbucket.s3.amazonaws.com"],
    })]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example2.com": FakeResponse(200),
        "https://ghostbucket.s3.amazonaws.com/":
            FakeResponse(404, b"<Error>The specified bucket does not exist</Error>"),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["ip"] == "10.0.0.2")["verdict"]
    assert v == {"takeoverable": True, "method": "PROVIDER_FINGERPRINT",
                 "platform": "Amazon S3", "confidence": "high", "review": False}
    body_calls = [c for c in client.calls if c == "https://ghostbucket.s3.amazonaws.com/"]
    assert len(body_calls) == 1


def test_not_claimable_cname_match_is_never_takeoverable(tmp_path):
    state = [_state("10.0.0.3", 443, "DANGLING_CNAME", ["old.example3.zzz"])]
    captures = [_capture("10.0.0.3", 443, "old.example3.zzz", {
        "status": "NXDOMAIN", "a": [], "aaaa": [],
        "cname_chain": ["cdn.fastly.net"],
    })]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})  # .zzz has no RDAP service; Fastly is not vulnerable -> no GET
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["ip"] == "10.0.0.3")["verdict"]
    assert v["takeoverable"] is False
    assert v["platform"] == "Fastly"
    assert client.calls == []


def test_dead_a_record_with_no_fingerprint_is_flagged_for_review(tmp_path):
    state = [_state("10.0.0.4", 443, "DEAD_A_RECORD", ["dead.example4.zzz"])]
    captures = [_capture("10.0.0.4", 443, "dead.example4.zzz",
                          {"status": "OK", "a": ["5.6.7.8"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["ip"] == "10.0.0.4")["verdict"]
    assert v == {"takeoverable": False, "method": "NONE", "platform": None,
                 "confidence": "low", "review": True}


def test_alive_and_inconclusive_targets_are_excluded_and_no_extra_gets(tmp_path):
    state = [
        _state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"]),
        _state("10.0.0.5", 443, "ALIVE_MCP", ["up.example.com"]),
        _state("10.0.0.6", 443, "ALIVE_NOT_MCP", ["web.example.com"]),
        _state("10.0.0.7", 443, "INCONCLUSIVE", ["flaky.example.com"]),
    ]
    captures = [
        _capture("10.0.0.1", 443, "ghost.example.com",
                  {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}),
    ]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example.com": FakeResponse(404),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    ips = {v["ip"] for v in verdicts}
    assert ips == {"10.0.0.1"}
    assert len(client.calls) == 1


def test_provider_generic_host_does_not_mask_dead_customer_domain(tmp_path):
    # A dead target carrying an EC2 reverse-DNS name that still resolves (OK)
    # alongside the deployer's own NXDOMAIN hostname. Stage 4 must RDAP the
    # customer domain (unregistered -> takeoverable), not amazonaws.com.
    state = [_state("18.218.114.162", 443, "DEAD_A_RECORD",
                    ["ec2-18-218-114-162.us-east-2.compute.amazonaws.com"])]
    captures = [
        _capture("18.218.114.162", 443, "dev.ghost.com",
                 {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}),
        _capture("18.218.114.162", 443,
                 "ec2-18-218-114-162.us-east-2.compute.amazonaws.com",
                 {"status": "OK", "a": ["18.218.114.162"], "aaaa": [], "cname_chain": []}),
    ]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/ghost.com": FakeResponse(404),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["ip"] == "18.218.114.162")["verdict"]
    assert v == {"takeoverable": True, "method": "RDAP_UNREGISTERED",
                 "platform": None, "confidence": "high", "review": False}
    # RDAP was asked about the customer domain, never amazonaws.com
    assert client.calls == ["https://rdap.example-registry.com/domain/ghost.com"]


def test_dark_host_on_live_ip_is_still_takeoverable(tmp_path):
    # The masking case that matters most: the target IP is ALIVE (a live sibling
    # vhost answered), so stage 3 labels it ALIVE_NOT_MCP — but a customer name
    # on the same IP has gone NXDOMAIN. Stage 4 judges the dark NAME on its own
    # DNS, decoupled from the target status, so the takeover still surfaces.
    state = [_state("18.218.114.162", 443, "ALIVE_NOT_MCP", ["api.live.com"])]
    captures = [
        _capture("18.218.114.162", 443, "dev.ghost.com",
                 {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}),
        _capture("18.218.114.162", 443, "api.live.com",
                 {"status": "OK", "a": ["18.218.114.162"], "aaaa": [], "cname_chain": []}),
    ]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/ghost.com": FakeResponse(404),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    dark = next(r for r in verdicts if r["judged_host"] == "dev.ghost.com")
    assert dark["verdict"]["takeoverable"] is True
    assert dark["verdict"]["method"] == "RDAP_UNREGISTERED"
    # the live sibling api.live.com is not dark, so it is never RDAP'd
    assert client.calls == ["https://rdap.example-registry.com/domain/ghost.com"]


def test_bare_ip_dark_host_is_never_a_takeover_candidate(tmp_path):
    # An IP literal that old captures forward-resolved as a name (NXDOMAIN) must
    # not be judged buyable — registrable "248.7" would NS-fallback to NXDOMAIN
    # and falsely report UNREGISTERED. The IP-literal guard drops it entirely.
    state = [_state("101.132.248.7", 443, "NO_DNS", ["101.132.248.7"])]
    captures = [_capture("101.132.248.7", 443, "101.132.248.7",
                         {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    class ExplodingResolver:
        async def resolve(self, *a, **k):
            raise AssertionError("a bare IP must never reach the NS fallback")

    output_path = tmp_path / "04_verdicts.json"
    s4_takeover.run(input_path=str(state_path), captures_path=str(captures_path),
                    output_path=str(output_path), contact=CONTACT,
                    client=FakeClient({}), rdap_bootstrap=BOOTSTRAP,
                    resolver=ExplodingResolver())
    verdicts = read_stage(str(output_path))
    assert verdicts == []  # no dark name, no review flag, nothing emitted


def test_missing_contact_raises_before_any_request(tmp_path):
    state = [_state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"])]
    state_path, captures_path = _setup(tmp_path, state, [])

    class ExplodingClient:
        async def get(self, *a, **kw):
            raise AssertionError("must not be called without --contact")

    try:
        s4_takeover.run(input_path=str(state_path), captures_path=str(captures_path),
                         contact=None, client=ExplodingClient())
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")
