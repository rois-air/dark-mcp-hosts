import json

from darkhosts import rdap
from darkhosts.stages import s4_takeover
from darkhosts.util_io import append_jsonl, read_stage, write_stage

CONTACT = "you@example.org"

BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}


class FakeResponse:
    def __init__(self, status_code, content=b""):
        self.status_code = status_code
        self.content = content

    def json(self):
        # Same shape as httpx: a non-JSON body raises rather than returning None.
        return json.loads(self.content)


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
        "target_id": f"{host}:{port}",
        "ip": ip, "port": port, "host": host, "path": None, "method": None,
        "layer_reached": "dns", "dns": dns, "http_status": None, "headers": {},
        "body_snippet": "", "tier": None, "error": None,
        "observed_at": "2026-01-01T00:00:00+00:00",
    }


def _state(host, port, status):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": status, "evidence": {"reason": "test"},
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
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    captures = [_capture("10.0.0.1", 443, "ghost.example.com",
                          {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example.com": FakeResponse(404),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["target_id"] == "ghost.example.com:443")["verdict"]
    assert v == {"takeoverable": True, "method": "RDAP_UNREGISTERED",
                 "platform": None, "confidence": "high", "review": False,
                 # a 404 carries no domain object, so there is no lifecycle
                 "rdap_lifecycle": None}


def test_dangling_cname_confirmed_by_body(tmp_path):
    state = [_state("old.example2.com", 443, "DANGLING_CNAME")]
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

    v = next(r for r in verdicts if r["target_id"] == "old.example2.com:443")["verdict"]
    assert v == {"takeoverable": True, "method": "PROVIDER_FINGERPRINT",
                 "platform": "Amazon S3", "confidence": "high", "review": False,
                 "rdap_lifecycle": None}
    body_calls = [c for c in client.calls if c == "https://ghostbucket.s3.amazonaws.com/"]
    assert len(body_calls) == 1


def test_not_claimable_cname_match_is_never_takeoverable(tmp_path):
    state = [_state("old.example3.zzz", 443, "DANGLING_CNAME")]
    captures = [_capture("10.0.0.3", 443, "old.example3.zzz", {
        "status": "NXDOMAIN", "a": [], "aaaa": [],
        "cname_chain": ["cdn.fastly.net"],
    })]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})  # .zzz has no RDAP service; Fastly is not vulnerable -> no GET
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["target_id"] == "old.example3.zzz:443")["verdict"]
    assert v["takeoverable"] is False
    assert v["platform"] == "Fastly"
    assert client.calls == []


def test_dead_a_record_with_no_fingerprint_is_flagged_for_review(tmp_path):
    state = [_state("dead.example4.zzz", 443, "DEAD_A_RECORD")]
    captures = [_capture("10.0.0.4", 443, "dead.example4.zzz",
                          {"status": "OK", "a": ["5.6.7.8"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    row = next(r for r in verdicts if r["target_id"] == "dead.example4.zzz:443")
    assert row["verdict"] == {"takeoverable": False, "method": "NONE", "platform": None,
                 "confidence": "low", "review": True, "rdap_lifecycle": None}
    # No dark host to judge on this target, so no registry was asked - the row
    # must say NOT_ASKED, never INCONCLUSIVE (which means asked and unclear).
    assert row["rdap_status"] == rdap.NOT_ASKED
    assert client.calls == []


def test_alive_and_inconclusive_targets_are_excluded_and_no_extra_gets(tmp_path):
    state = [
        _state("ghost.example.com", 443, "NO_DNS"),
        _state("up.example.com", 443, "ALIVE_MCP"),
        _state("web.example.com", 443, "ALIVE_NOT_MCP"),
        _state("flaky.example.com", 443, "INCONCLUSIVE"),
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

    target_ids = {v["target_id"] for v in verdicts}
    assert target_ids == {"ghost.example.com:443"}
    assert len(client.calls) == 1


def test_provider_generic_host_is_never_rdap_checked(tmp_path):
    # An EC2 reverse-DNS name that has (hypothetically) gone dark must never be
    # judged buyable - its registrable domain (amazonaws.com) is not the
    # deployer's, it's the platform's, and is always registered anyway.
    state = [_state("ec2-18-218-114-162.us-east-2.compute.amazonaws.com", 443, "NO_DNS")]
    captures = [_capture("18.218.114.162", 443,
                         "ec2-18-218-114-162.us-east-2.compute.amazonaws.com",
                         {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    assert verdicts == []  # provider-generic name excluded from _dark_hosts entirely
    assert client.calls == []


def test_ephemeral_tunnel_host_is_never_a_takeover_candidate(tmp_path):
    state = [_state("abcd1234.trycloudflare.com", 443, "NO_DNS")]
    captures = [_capture("10.0.0.9", 443, "abcd1234.trycloudflare.com",
                         {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    assert verdicts == []
    assert client.calls == []


def test_bare_ip_dark_host_is_never_a_takeover_candidate(tmp_path):
    # An IP literal that old captures forward-resolved as a name (NXDOMAIN) must
    # not be judged buyable — registrable "248.7" would NS-fallback to NXDOMAIN
    # and falsely report UNREGISTERED. The IP-literal guard drops it entirely.
    state = [_state("101.132.248.7", 443, "NO_DNS")]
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
    state = [_state("ghost.example.com", 443, "NO_DNS")]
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


def test_a_dark_name_in_redemption_is_flagged_without_becoming_takeoverable(tmp_path):
    """The population this whole feature exists for: NXDOMAIN (so it reads dark),
    RDAP 200 (so it reads REGISTERED and used to be dropped as uninteresting),
    and in redemption - meaning anyone can buy it in roughly 5-35 days.

    `takeoverable` must stay False. It means "someone could take this over now",
    and right now nobody can: the domain is held. Overloading it would put names
    into the takeoverable count that no notified party can act on today.
    """
    state = [_state("ghost.expiring.com", 443, "NO_DNS")]
    captures = [_capture("203.0.113.5", 443, "ghost.expiring.com",
                         {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/expiring.com": FakeResponse(
            200, json.dumps({
                "objectClassName": "domain",
                "status": ["redemptionPeriod", "client transfer prohibited"],
                "events": [{"eventAction": "expiration",
                            "eventDate": "1999-04-01T00:00:00Z"}],
            }).encode()),
    })
    row = _run(tmp_path, state_path, captures_path, client)[0]

    assert row["rdap_status"] == "REGISTERED"      # unchanged, as every caller expects
    assert row["verdict"]["takeoverable"] is False
    life = row["verdict"]["rdap_lifecycle"]
    assert life["pending_release"] is True
    assert life["pending_release_reasons"] == ["expiration_passed", "redemption_period"]
    assert life["epp_statuses"] == ["client transfer prohibited", "redemption period"]
    assert life["events"] == {"expiration": "1999-04-01T00:00:00Z"}


def test_a_registry_that_publishes_nothing_still_gets_a_lifecycle(tmp_path):
    """An empty domain object is a registry declining to publish, not a crash
    and not an absence of an answer - so the arrays are empty but present."""
    state = [_state("ghost.quiet.com", 443, "NO_DNS")]
    captures = [_capture("203.0.113.6", 443, "ghost.quiet.com",
                         {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/quiet.com":
            FakeResponse(200, b'{"objectClassName": "domain"}'),
    })
    row = _run(tmp_path, state_path, captures_path, client)[0]

    assert row["verdict"]["rdap_lifecycle"] == {
        "epp_statuses": [], "events": {}, "pending_release": False,
        "pending_release_reasons": []}
