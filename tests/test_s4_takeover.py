import inspect
import json
import re

from darkhosts import rdap
from darkhosts.stages import s4_takeover
from darkhosts.stages.s4_takeover import is_claim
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


def _run(tmp_path, state_path, captures_path, client, bootstrap=None):
    output_path = tmp_path / "04_verdicts.json"
    s4_takeover.run(input_path=str(state_path), captures_path=str(captures_path),
                     output_path=str(output_path), contact=CONTACT, client=client,
                     rdap_bootstrap=bootstrap if bootstrap is not None else BOOTSTRAP)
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
    assert v == {"method": "RDAP_UNREGISTERED",
                 "platform": None, "confidence": "high",
                 # NXDOMAIN, so nothing is on the slot; the registry says nobody
                 # holds the domain, which is the one HIGH grade the rdap route
                 # can produce - and those two together ARE `takeoverable`.
                 "served": "NOTHING",
                 "claimable": {"grade": "HIGH", "via": "rdap", "reason": None},
                 "review": False,
                 "reason": "rdap_unregistered_domain",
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
    assert v == {"method": "PROVIDER_FINGERPRINT",
                 "platform": "Amazon S3", "confidence": "high",
                 # Dark, so the slot is empty by DNS alone. S3's
                 # claim_custom_domain is true and the name arrived by CNAME, so
                 # mechanism A grades HIGH - and outranks the registry's NO on
                 # example2.com, which is a different question about a different
                 # name.
                 "served": "NOTHING",
                 "claimable": {"grade": "HIGH", "via": "custom_domain", "reason": None},
                 "review": False,
                 "reason": "dark_name_platform_match",
                 "rdap_lifecycle": None}
    body_calls = [c for c in client.calls if c == "https://ghostbucket.s3.amazonaws.com/"]
    assert len(body_calls) == 1


def test_a_fastly_match_is_confirmed_but_still_not_a_claim(tmp_path):
    state = [_state("old.example3.zzz", 443, "DANGLING_CNAME")]
    captures = [_capture("10.0.0.3", 443, "old.example3.zzz", {
        "status": "NXDOMAIN", "a": [], "aaaa": [],
        "cname_chain": ["cdn.fastly.net"],
    })]
    state_path, captures_path = _setup(tmp_path, state, captures)

    # Fastly HAS a body fingerprint, so a GET here can actually match something
    # and is worth spending. It used to be suppressed by `confirmation:
    # not_claimable` - a field that asserted unclaimability while the means to
    # confirm sat in the same entry. Claimability is now the graded fields' to
    # state, and Fastly's tenant slot is an open UNKNOWN, so the question is
    # live and the request buys an answer.
    client = FakeClient({"https://cdn.fastly.net/":
                         FakeResponse(404, b"Fastly error: unknown domain")})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    v = next(r for r in verdicts if r["target_id"] == "old.example3.zzz:443")["verdict"]
    assert v["platform"] == "Fastly"
    # Confirmed, and STILL not a claim: claim_custom_domain is NO and the tenant
    # slot is unresearched, so nothing reaches HIGH.
    assert v["claimable"]["grade"] in ("UNKNOWN", "NO"), v["claimable"]
    assert is_claim(v) is False


def test_dead_a_record_with_no_fingerprint_is_an_open_registry_question(tmp_path):
    # dead.example4.zzz: .zzz has no RDAP service in BOOTSTRAP and no resolver
    # is injected, so the T28 registry lookup this stub row now performs
    # settles INCONCLUSIVE with zero HTTP calls - the fake-RDAP-inconclusive
    # acceptance case.
    #
    # Was ..._is_flagged_for_review, asserting review True. The open question is
    # unchanged, it just moved to the field that can say WHAT is open: the
    # registry never answered, so the rdap route grades UNKNOWN. `review` no
    # longer carries it, because a human re-reading the same lookup does not
    # settle it - review now means only "we could not observe the slot", and
    # DEAD_A_RECORD already says nothing is on it.
    state = [_state("dead.example4.zzz", 443, "DEAD_A_RECORD")]
    captures = [_capture("10.0.0.4", 443, "dead.example4.zzz",
                          {"status": "OK", "a": ["5.6.7.8"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    row = next(r for r in verdicts if r["target_id"] == "dead.example4.zzz:443")
    assert row["verdict"] == {"method": "NONE", "platform": None,
                 "confidence": "low",
                 "served": "NOTHING",
                 "claimable": {"grade": "UNKNOWN", "via": "rdap", "reason": s4_takeover.UNKNOWN_REGISTRY_INCONCLUSIVE},
                 # UNKNOWN grade -> review. The registry could not say who holds
                 # this, and asking again is a thing a human can actually do.
                 "review": True,
                 "reason": "dead_a_record_rdap_inconclusive", "rdap_lifecycle": None}
    # A lookup WAS performed (the name is right there in target_id), so the
    # row must say INCONCLUSIVE, never NOT_ASKED (T27's "nobody asked").
    assert row["rdap_status"] == rdap.INCONCLUSIVE
    assert client.calls == []


def test_dead_a_record_ip_literal_target_stays_not_asked(tmp_path):
    # No name in target_id at all - there is genuinely nothing to ask, so T27's
    # NOT_ASKED still applies and no lookup is attempted.
    state = [_state("10.0.0.9", 443, "DEAD_A_RECORD")]
    captures = [_capture("10.0.0.9", 443, "10.0.0.9",
                          {"status": "OK", "a": ["10.0.0.9"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({})
    verdicts = _run(tmp_path, state_path, captures_path, client)

    row = next(r for r in verdicts if r["target_id"] == "10.0.0.9:443")
    assert row["rdap_status"] == rdap.NOT_ASKED
    assert row["verdict"] == {"method": "NONE", "platform": None,
                 "confidence": "low",
                 # Nothing was asked, so no route scored at all: `via` is None
                 # and the grade is the honest UNKNOWN - which routes to review.
                 "served": "NOTHING",
                 "claimable": {"grade": "UNKNOWN", "via": None, "reason": s4_takeover.UNKNOWN_PLATFORM_UNVENDORED},
                 "review": True,
                 "reason": "dead_a_record_ip_literal", "rdap_lifecycle": None}
    assert client.calls == []


def test_dead_a_record_registered_domain_settles_as_clean_negative(tmp_path):
    state = [_state("dead.example5.com", 443, "DEAD_A_RECORD")]
    captures = [_capture("10.0.0.5", 443, "dead.example5.com",
                          {"status": "OK", "a": ["5.6.7.9"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example5.com": FakeResponse(200, b"{}"),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    row = next(r for r in verdicts if r["target_id"] == "dead.example5.com:443")
    assert row["rdap_status"] == rdap.REGISTERED
    assert is_claim(row["verdict"]) is False
    # Somebody holds the domain: the registry route is a clean NO, which is what
    # makes this a settled negative rather than an absence of an answer.
    assert row["verdict"]["claimable"] == {"grade": "NO", "via": "rdap", "reason": None}
    assert row["verdict"]["review"] is False
    assert "contradiction" not in row["verdict"]


def test_dead_a_record_unregistered_domain_is_a_contradiction_not_a_finding(tmp_path):
    state = [_state("dead.example6.com", 443, "DEAD_A_RECORD")]
    captures = [_capture("10.0.0.6", 443, "dead.example6.com",
                          {"status": "OK", "a": ["5.6.7.10"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example6.com": FakeResponse(404),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    row = next(r for r in verdicts if r["target_id"] == "dead.example6.com:443")
    assert row["rdap_status"] == rdap.UNREGISTERED
    # THE guard. `takeoverable` is now derived - served NOTHING and grade HIGH -
    # and DEAD_A_RECORD is a dark status, so served IS NOTHING here. The only
    # thing keeping this row unpublished is the grade, so pin it: a registry
    # answer that the name's own A record contradicts is not usable as an
    # answer, and UNREGISTERED must not reach the rdap route's HIGH.
    assert row["verdict"]["claimable"] == {"grade": "UNKNOWN", "via": "rdap", "reason": s4_takeover.UNKNOWN_REGISTRY_INCONCLUSIVE}
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["contradiction"] == (
        "dead_a_record_but_registrable_domain_unregistered")


def test_dead_a_record_multi_label_sld_asks_the_right_domain(tmp_path):
    # RDAP's bootstrap indexes by the bare TLD ("br"), never the multi-label
    # SLD - only the /domain/ path carries the full registrable domain.
    br_bootstrap = {"services": [[["br"], ["https://rdap.example-registry.com"]]]}
    state = [_state("dead.foo.example7.com.br", 443, "DEAD_A_RECORD")]
    captures = [_capture("10.0.0.7", 443, "dead.foo.example7.com.br",
                          {"status": "OK", "a": ["5.6.7.11"], "aaaa": [], "cname_chain": []})]
    state_path, captures_path = _setup(tmp_path, state, captures)

    client = FakeClient({
        "https://rdap.example-registry.com/domain/example7.com.br": FakeResponse(200, b"{}"),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client, bootstrap=br_bootstrap)

    row = next(r for r in verdicts if r["target_id"] == "dead.foo.example7.com.br:443")
    assert row["rdap_status"] == rdap.REGISTERED
    assert client.calls == ["https://rdap.example-registry.com/domain/example7.com.br"]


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
    assert is_claim(row["verdict"]) is False
    life = row["verdict"]["rdap_lifecycle"]
    assert life["pending_release"] is True
    assert life["pending_release_reasons"] == ["expiration_passed", "redemption_period"]
    assert life["epp_statuses"] == ["client transfer prohibited", "redemption period"]
    assert life["events"] == {"expiration": "1999-04-01T00:00:00Z"}
    assert row["verdict"]["reason"] == "no_platform_match"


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
    assert row["verdict"]["reason"] == "no_platform_match"


def test_every_verdict_reason_is_in_the_documented_vocabulary(tmp_path):
    """A group-by-reason over the output is only a faithful partition if every
    label a run can produce is enumerated in one place (s4_takeover.REASONS)."""
    state = [
        _state("ghost.example.com", 443, "NO_DNS"),
        _state("old.example2.com", 443, "DANGLING_CNAME"),
        _state("old.example3.zzz", 443, "DANGLING_CNAME"),
        _state("dead.example4.zzz", 443, "DEAD_A_RECORD"),
        _state("10.0.0.9", 443, "DEAD_A_RECORD"),
    ]
    captures = [
        _capture("10.0.0.1", 443, "ghost.example.com",
                 {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}),
        _capture("10.0.0.2", 443, "old.example2.com", {
            "status": "NXDOMAIN", "a": [], "aaaa": [],
            "cname_chain": ["ghostbucket.s3.amazonaws.com"],
        }),
        _capture("10.0.0.3", 443, "old.example3.zzz", {
            "status": "NXDOMAIN", "a": [], "aaaa": [],
            "cname_chain": ["cdn.fastly.net"],
        }),
        _capture("10.0.0.4", 443, "dead.example4.zzz",
                 {"status": "OK", "a": ["5.6.7.8"], "aaaa": [], "cname_chain": []}),
        _capture("10.0.0.9", 443, "10.0.0.9",
                 {"status": "OK", "a": ["10.0.0.9"], "aaaa": [], "cname_chain": []}),
    ]
    state_path, captures_path = _setup(tmp_path, state, captures)
    client = FakeClient({
        "https://rdap.example-registry.com/domain/example.com": FakeResponse(404),
        "https://rdap.example-registry.com/domain/example2.com": FakeResponse(200),
        "https://ghostbucket.s3.amazonaws.com/":
            FakeResponse(404, b"<Error>The specified bucket does not exist</Error>"),
    })
    verdicts = _run(tmp_path, state_path, captures_path, client)

    assert len(verdicts) == 5
    for row in verdicts:
        reason = row["verdict"]["reason"]
        assert reason, row
        assert reason in s4_takeover.REASONS, reason


def test_every_reason_label_in_the_source_is_documented():
    """Every `"reason": "..."` literal and `["reason"] = "..."` assignment in
    the module - including the resolving-lane branches exercised only by
    test_degate.py/test_tenant_slot.py, not by this file - must name a key
    that actually exists in REASONS. Catches a typo'd label at review time
    rather than at whatever grouped dashboard first goes looking for it."""
    source = inspect.getsource(s4_takeover)
    used = set(re.findall(r'"reason"\]\s*=\s*"([a-z_]+)"', source))
    used |= set(re.findall(r'"reason":\s*"([a-z_]+)"', source))
    assert used, "no reason literals found - did the vocabulary move?"
    assert used <= set(s4_takeover.REASONS), used - set(s4_takeover.REASONS)


# ---- T36: occupancy is folded across ALL of a host's captures --------

LIVE_DNS = {"status": "OK", "a": ["203.0.113.20"], "aaaa": [], "cname_chain": []}


def _http_capture(host, path, method, body, status):
    """A stage-2 capture that reached HTTP, for the evidence loader."""
    c = _capture("203.0.113.20", 443, host, LIVE_DNS)
    c.update({"path": path, "method": method, "body_snippet": body,
              "http_status": status, "layer_reached": "http"})
    return c


def _evidence(tmp_path, captures):
    captures_path = tmp_path / "02_captures.jsonl"
    for c in captures:
        append_jsonl(str(captures_path), c)
    return s4_takeover._load_host_evidence(str(captures_path))


def test_a_bodiless_401_makes_a_host_occupied(tmp_path):
    """An MCP endpoint's 401 frequently carries no body at all, and the loader
    dropped every bodiless capture before ranking. The surviving `GET / 404 Not
    Found` is then correctly refused as occupancy and the host went to review
    even though it was plainly challenging for credentials. No platform's
    vacant-slot page asks anyone to authenticate."""
    ev = _evidence(tmp_path, [
        _http_capture("tenant.example", "/mcp", "GET", "", 401),
        _http_capture("tenant.example", "/mcp/", "POST", "", 401),
        _http_capture("tenant.example", "/", "GET", "Not Found", 404),
        _http_capture("bare.example", "/mcp", "GET", "", 401),
    ])
    assert ev["tenant.example"] == ("Not Found", 404, True)
    # Nothing usable to match a fingerprint against, but the slot is somebody's:
    # the row must survive the return filter rather than vanish.
    assert ev["bare.example"] == (None, None, True)


def test_a_200_on_an_unranked_capture_still_makes_a_host_occupied(tmp_path):
    """The rank picks ONE capture to supply a body; occupancy is a question
    about the whole host. Here there is no `GET /` at all, so is_GET outranks
    is_root and the pick is a 404 on /sse - while a POST to root returned the
    app's own name and version."""
    ev = _evidence(tmp_path, [
        _http_capture("mini.example", "/", "POST",
                      '{"name":"financial-app-mcp","version":"1.0.0"}', 200),
        _http_capture("mini.example", "/mcp", "POST", '{"error":"unauthorized"}', 401),
        _http_capture("mini.example", "/sse", "GET", "Not found", 404),
    ])
    assert ev["mini.example"] == ("Not found", 404, True)


def test_a_405_is_never_occupancy_however_long_its_body(tmp_path):
    """The GitHub Pages / nginx case, and the reason the unusable-status filter
    sits INSIDE the occupancy fold. Stage 2 probes each path with GET, POST and
    MODERN; the non-GET attempts draw an nginx "405 Not Allowed" from the edge,
    which is the transport refusing a method, not an app on the slot. Scoring it
    as occupancy publishes a confident false negative on a name that may be wide
    open - the dangerous direction."""
    ev = _evidence(tmp_path, [
        _http_capture("user.example", "/", "POST", "405 Not Allowed", 405),
        _http_capture("user.example", "/mcp", "POST", "405 Not Allowed", 405),
        _http_capture("user.example", "/", "GET",
                      "There isn't a GitHub Pages site here", 404),
        _http_capture("refused.example", "/", "POST", "405 Not Allowed", 405),
    ])
    assert ev["user.example"] == ("There isn't a GitHub Pages site here", 404, False)
    # Only method refusals: still no evidence of any kind, still omitted.
    assert "refused.example" not in ev


def test_a_bodiless_403_does_not_make_a_host_occupied(tmp_path):
    """401 only, deliberately. A WAF or edge ACL in front of a VACANT slot can
    answer 403, so it does not discriminate between an app and an empty one.
    (A 403 WITH a body is still occupancy under the pre-existing not-404 rule;
    this pins the bodiless case, which is what the 401 branch changed.)"""
    ev = _evidence(tmp_path, [
        _http_capture("walled.example", "/mcp", "GET", "", 403),
    ])
    assert "walled.example" not in ev
    assert s4_takeover._is_occupied("", 403) is False
    assert s4_takeover._is_occupied("", 401) is True


def test_the_ranked_body_is_unchanged_by_the_occupancy_fold(tmp_path):
    """`best` selection is a separate job - supplying a body to match a platform
    fingerprint against - and this fix must not disturb it."""
    ev = _evidence(tmp_path, [
        _http_capture("app.example", "/mcp", "GET", "<html>from /mcp</html>", 200),
        _http_capture("app.example", "/", "GET", "<html>from root</html>", 200),
        _http_capture("app.example", "/", "POST", "<html>later POST</html>", 405),
    ])
    assert ev["app.example"] == ("<html>from root</html>", 200, True)
