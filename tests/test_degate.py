"""The de-gated platform lane, the per-endpoint throttle, and the RDAP cache.

Offline: client, resolver, bootstrap and clock are all injected.

The rule under test that matters most: on a name that STILL RESOLVES, a CNAME
matching a platform pattern proves nothing, because a claimed app and an
abandoned one carry the same CNAME. Only the platform's own not-found body
distinguishes them. Getting this wrong marks all 243 body-lane names
takeoverable on the first run, and every one of them reads as a real finding.
"""
import asyncio
import json

import pytest

from darkhosts import config, rdap
from darkhosts.rdap_cache import RdapCache
from darkhosts.platforms import match_cname
from darkhosts.stages import s4_takeover
from darkhosts.stages.s4_takeover import is_claim
from darkhosts.util_io import append_jsonl, read_stage, write_stage
from darkhosts.util_net import RegistryThrottle

CONTACT = "you@example.org"
BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}

# platforms.json's real Vercel entry: CNAME *.vercel.app, confirmation body.
VERCEL_UNCLAIMED = b"The deployment could not be found on Vercel"
VERCEL_CLAIMED = b"<html>a perfectly normal running app</html>"


class FakeResponse:
    def __init__(self, status_code, content=b""):
        self.status_code = status_code
        self.content = content


class FakeClient:
    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        if url not in self._plan:
            raise AssertionError(f"unplanned request to {url}")
        return self._plan[url]


def _live_cname(host, target):
    """A name that resolves fine, via a CNAME to a platform."""
    return {"status": "OK", "a": ["203.0.113.10"], "aaaa": [],
            "cname_chain": [target]}


def _setup(tmp_path, host, dns, seed_targets=None):
    state = [{"target_id": f"{host}:443", "host": host, "port": 443,
              "resolution_status": "ALIVE", "evidence": {"reason": "test"}}]
    write_stage(str(tmp_path / "03_state.json"), state)
    append_jsonl(str(tmp_path / "02_captures.jsonl"), {
        "target_id": f"{host}:443", "ip": "203.0.113.10", "port": 443,
        "host": host, "path": None, "method": None, "layer_reached": "dns",
        "dns": dns, "http_status": None, "headers": {}, "body_snippet": "",
        "tier": None, "error": None, "observed_at": "2026-01-01T00:00:00+00:00"})
    if seed_targets is not None:
        write_stage(str(tmp_path / "01_seed.json"), seed_targets)
    return tmp_path


def _run(tmp_path, client, **kw):
    out = tmp_path / "04_verdicts.json"
    seed = tmp_path / "01_seed.json"
    s4_takeover.run(
        input_path=str(tmp_path / "03_state.json"),
        captures_path=str(tmp_path / "02_captures.jsonl"),
        output_path=str(out), seed_path=str(seed) if seed.exists() else "",
        contact=CONTACT, client=client, rdap_bootstrap=BOOTSTRAP, **kw)
    return read_stage(str(out))


SHARED = "cname.vercel-dns.com"   # what real Vercel custom domains point at


def test_the_get_goes_to_the_name_under_test_not_the_cname_target(tmp_path):
    """THE regression. 128 live claimed sites were published as takeoverable
    because the fetch went to the CNAME target - one shared ingress serving
    every Vercel custom domain, which answers "deployment could not be found"
    for claimed and abandoned names alike.

    The plan here answers the unclaimed fingerprint at the SHARED host and a
    running app at the name itself: the old code scores this takeoverable, the
    correct code scores it claimed. FakeClient raises on any unplanned URL, so
    the asserted call list is exhaustive.
    """
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", SHARED))
    client = FakeClient({f"https://{SHARED}/": FakeResponse(404, VERCEL_UNCLAIMED),
                         "https://app.example.com/": FakeResponse(200, VERCEL_CLAIMED)})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == ["https://app.example.com/"]
    assert is_claim(rows[0]["verdict"]) is False
    assert rows[0]["verdict"]["confidence"] == "high"
    assert rows[0]["verdict"]["review"] is False


def test_an_unclaimed_slot_on_a_live_name_is_takeoverable(tmp_path):
    """The finding the lane exists for: DNS points at Vercel, Vercel says it has
    no deployment for this name, so the slot is there for the taking."""
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", SHARED))
    client = FakeClient({"https://app.example.com/": FakeResponse(404, VERCEL_UNCLAIMED)})
    rows = _run(tmp_path, client, degate=True)

    assert rows[0]["verdict"] == {
        "method": "PROVIDER_FINGERPRINT",
        "platform": "Vercel", "confidence": "high",
        # Vercel's own not-found body for THIS name: the slot is measurably
        # empty. Two routes are in play - claim_custom_domain true (HIGH) and
        # claim_tenant_slot true with a body that cannot see the slot (MEDIUM) -
        # and the highest wins, naming the route it came from.
        "served": "NOTHING",
        "claimable": {"grade": "HIGH", "via": "custom_domain", "reason": None},
        "review": False,
        # This assertion moved to resolving_reclaim_undocumented for one commit
        # and that was WRONG - it was matching a bug, not a design change. The
        # branch had gone inert (`mech(m) is True` against graded strings), so
        # NO platform could reach "mechanism confirmed" any more. Restored, and
        # the predicate is now `_possible()` so the three call sites cannot go
        # inert one at a time again.
        "reason": "resolving_mechanism_confirmed",
        # RDAP is not applicable to a resolving name, so nothing was parsed
        "rdap_lifecycle": None}
    # RDAP must NOT have been asked: the name resolves, so its apex is
    # registered by construction and a lookup is a wasted third-party request.
    assert rows[0]["rdap_status"] == rdap.NOT_APPLICABLE
    assert rows[0]["resolution_status"] == "RESOLVES"


def test_a_get_that_never_landed_is_not_a_clean_negative(tmp_path):
    """A timeout must not read as "the slot is claimed". Every transient network
    failure would otherwise silently retire a real finding."""
    class Dead:
        calls = []

        async def get(self, url, headers=None):
            self.calls.append(url)
            raise OSError("connection refused")

    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", SHARED))
    rows = _run(tmp_path, Dead(), degate=True)

    assert is_claim(rows[0]["verdict"]) is False
    assert rows[0]["verdict"]["confidence"] == "low"
    assert rows[0]["verdict"]["review"] is True


def test_reopening_railways_tenant_slot_reopens_the_request_too(tmp_path):
    """Railway, and the cost of grading its tenant slot MEDIUM on 2026-08-25.

    Mechanism A is a documented NO - Railway verifies a TXT record before it
    routes any traffic. Mechanism B was `null`, and a NO plus an unresearched
    question still counted as settled, so the name was answered for free.

    Grading B MEDIUM makes the question live, and a live question is worth one
    GET: Railway does hold a body fingerprint, so the request can actually
    match something. This is the footprint side of that decision, pinned here
    rather than discovered in a run - the same trade `_settled_negative` makes
    everywhere, now falling the other way for 111 hosts.
    """
    _setup(tmp_path, "app.example.com",
           _live_cname("app.example.com", "svc.up.railway.app"))
    client = FakeClient({"https://app.example.com/": FakeResponse(404, b"nothing to match")})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == ["https://app.example.com/"]
    assert is_claim(rows[0]["verdict"]) is False
    # Both routes are still pinned by name: the shut door and the open question.
    assert rows[0]["verdict"]["claimable"] == {"grade": "MEDIUM", "via": "tenant_slot",
                                               "reason": None}


def test_a_platform_that_prevents_the_custom_domain_lane_is_a_clean_negative(tmp_path):
    """Was test_a_vulnerable_platform_we_cannot_confirm_is_queued_for_review,
    which used Elastic Beanstalk and expected review=True on the strength of
    `vulnerable: true`. That value came from `confirmation: target_nxdomain`,
    not from anything about Beanstalk. On the actual mechanism this lane tests,
    Beanstalk is a documented NO: it has no hostname registration at all, so an
    environment only ever receives traffic already addressed to its own name and
    an attacker's differently-named environment cannot be reached. False, not
    unknown, so it is answered rather than queued."""
    _setup(tmp_path, "app.example.com",
           _live_cname("app.example.com", "env.eu-west-2.elasticbeanstalk.com"))
    client = FakeClient({})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == []
    assert is_claim(rows[0]["verdict"]) is False
    # Was `review is False` for "answered rather than queued". The answer is now
    # named outright, which is the stronger assertion: a documented NO on the one
    # mechanism this lane tests. Nothing was fetched, so the SLOT is still
    # unobserved and review (which now means only that) is True.
    assert rows[0]["verdict"]["claimable"] == {"grade": "NO", "via": "custom_domain", "reason": None}
    assert rows[0]["verdict"]["review"] is True


def test_an_unknown_mechanism_is_reviewed_never_silently_dropped(tmp_path):
    """THE bug this schema exists to fix. Cloudflare Pages has no documented
    answer on whether an attacker can attach a foreign custom domain, so
    `claim_custom_domain` is null. A null is an open question: it must reach a
    human, not fall through to "nothing here". Under the old single boolean this
    name reported as nothing at all - not takeoverable, not even queued."""
    assert match_cname("site.pages.dev")["claim_custom_domain"] == "UNKNOWN"
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", "site.pages.dev"))
    # An unknown DOES buy one request now (changed 2026-08-23). The old rule
    # said a body "cannot answer it", which conflated two questions: a body
    # cannot say whether a freed slot is CLAIMABLE, but it can say whether the
    # slot is OCCUPIED, and an occupied slot is unclaimable under every
    # mechanism at once. Withholding the request left 62 names with no evidence
    # of any kind in front of a human. Here the answer is inconclusive - a bare
    # 404 on a platform with no fingerprint - so the name still reaches review,
    # which is the property this test exists to protect.
    client = FakeClient({"https://app.example.com/": FakeResponse(404, b"nope")})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == ["https://app.example.com/"]
    assert is_claim(rows[0]["verdict"]) is False
    assert rows[0]["verdict"]["review"] is True


def test_a_platform_that_frees_its_tenant_slot_is_visible_not_silent(tmp_path):
    """Render is the case that proves the two mechanisms are different
    questions: it is unknown-to-negative on custom domains, but a deleted Render
    service demonstrably frees its <service>.onrender.com name. Filed under one
    conflated `vulnerable: false` that whole population read as "not a takeover"
    and was reported as nothing. With DEGATE_DIRECT_TENANTS on, the name that IS
    the slot is judged on claim_tenant_slot and comes out as a finding to look
    at."""
    render = match_cname("svc.onrender.com")
    assert render["claim_tenant_slot"] == "HIGH"
    assert render["claim_custom_domain"] is not True   # the lanes disagree

    monkey = pytest.MonkeyPatch()
    monkey.setattr(config, "DEGATE_DIRECT_TENANTS", True)
    try:
        # No CNAME: the name IS the tenant slot.
        _setup(tmp_path, "svc.onrender.com",
               {"status": "OK", "a": ["203.0.113.10"], "aaaa": [], "cname_chain": []})
        rows = _run(tmp_path, FakeClient({}), degate=True)
    finally:
        monkey.undo()

    assert len(rows) == 1
    assert rows[0]["host"] == "svc.onrender.com"
    assert rows[0]["verdict"]["platform"] == "Render"
    assert rows[0]["verdict"]["review"] is True        # visible...
    assert is_claim(rows[0]["verdict"]) is False  # ...but never claimed unconfirmed


def test_direct_tenant_names_are_judged_by_default(tmp_path):
    """A name that IS a tenant slot is judged now that judging one costs no
    request: stage 4 reads the body stage 2 already captured for that host.

    This flipped on 2026-08-22. It was gated because confirming a direct tenant
    meant a GET to a live host, which widened the footprint beyond "one GET per
    dark candidate" - and with the lane off, 1,040 names in the 08-22 arms were
    never judged at all."""
    _setup(tmp_path, "svc.onrender.com",
           {"status": "OK", "a": ["203.0.113.10"], "aaaa": [], "cname_chain": []})
    rows = _run(tmp_path, FakeClient({}), degate=True)
    assert [r["host"] for r in rows] == ["svc.onrender.com"]
    assert rows[0]["verdict"]["platform"] == "Render"
    # Render's claim_tenant_slot is null and no body was captured here, so the
    # honest answer is an open question - never a silent negative.
    assert is_claim(rows[0]["verdict"]) is False
    assert rows[0]["verdict"]["review"] is True


def test_the_direct_tenant_switch_still_closes_the_lane(tmp_path, monkeypatch):
    """The footprint switch still works, it just defaults the other way now."""
    monkeypatch.setattr(config, "DEGATE_DIRECT_TENANTS", False)
    _setup(tmp_path, "svc.onrender.com",
           {"status": "OK", "a": ["203.0.113.10"], "aaaa": [], "cname_chain": []})
    assert _run(tmp_path, FakeClient({}), degate=True) == []


def test_the_live_get_can_be_turned_off_without_touching_the_dark_lane(tmp_path,
                                                                       monkeypatch):
    """DEGATE_LIVE_HOST_GET is the footprint switch. Off, the lane still lists
    its candidates for review - it just stops asserting about them."""
    monkeypatch.setattr(config, "DEGATE_LIVE_HOST_GET", False)
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", SHARED))
    client = FakeClient({})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == []
    assert is_claim(rows[0]["verdict"]) is False
    assert rows[0]["verdict"]["review"] is True


def test_the_body_lane_still_confirms_a_DARK_name(tmp_path):
    """The lane is not dead - on a dangling CNAME the target genuinely is the
    unclaimed slot, so the fingerprint means what it says. Only the resolving
    lane lost its claim."""
    dns = {"status": "NXDOMAIN", "a": [], "aaaa": [],
           "cname_chain": ["ghost.vercel.app"]}
    _setup(tmp_path, "app.example.com", dns)
    client = FakeClient({"https://ghost.vercel.app/": FakeResponse(404, VERCEL_UNCLAIMED)})
    rows = _run(tmp_path, client, degate=True)

    assert is_claim(rows[0]["verdict"]) is True
    assert rows[0]["verdict"]["confidence"] == "high"
    # RDAP first (the name is dark, so its registration is a live question),
    # then the one body confirmation.
    assert client.calls == ["https://rdap.example-registry.com/domain/example.com",
                            "https://ghost.vercel.app/"]


def test_degate_off_leaves_the_live_name_alone(tmp_path):
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", "ghost.vercel.app"))
    client = FakeClient({})
    assert _run(tmp_path, client, degate=False) == []
    assert client.calls == []


def test_checked_at_and_provenance_are_recorded(tmp_path):
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", "ghost.vercel.app"),
           seed_targets=[{"target_id": "app.example.com:443",
                          "authority": "app.example.com", "port": 443, "kind": "name",
                          "sources": [{"source": "registry:official"}]}])
    client = FakeClient({"https://ghost.vercel.app/": FakeResponse(404, VERCEL_UNCLAIMED)})
    rows = _run(tmp_path, client, degate=True)
    assert rows[0]["provenance"] == "PUBLISHED_LISTING"
    # A snapshot date cannot answer "when was THIS name last checked".
    assert rows[0]["checked_at"].startswith("20")


@pytest.mark.parametrize("sources,kind,expected", [
    ([{"source": "registry:pulsemcp"}], "name", "PUBLISHED_LISTING"),
    ([{"source": "censys_web"}], "name", "CERT_OR_WEB_PROPERTY"),
    ([{"source": "shodan"}], "ip", "SCANNER_PTR_LABEL"),
    ([{"source": "shodan"}], "name", "UNKNOWN"),
])
def test_provenance_classes(tmp_path, sources, kind, expected):
    """coppertruth.net was high-confidence takeoverable from 08-10 and worthless:
    a Shodan PTR label on an IP whose real MCP service was a different name.
    UNKNOWN is deliberately a real answer rather than a guess."""
    seed = [{"target_id": "h.example:443", "authority": "h.example", "port": 443,
             "kind": kind, "sources": sources}]
    write_stage(str(tmp_path / "01_seed.json"), seed)
    assert s4_takeover._provenance(str(tmp_path / "01_seed.json")) == {"h.example": expected}


def test_ptr_label_alias_on_an_ip_target_is_scanner_attached(tmp_path):
    """The coppertruth.net shape exactly: an IP-keyed target carrying both the
    PTR label and the name actually serving, as aliases of each other."""
    seed = [{"target_id": "203.0.113.7:443", "authority": "203.0.113.7", "port": 443,
             "kind": "ip", "aliases": ["ptr-label.example", "real-service.example"],
             "sources": [{"source": "shodan"}]}]
    write_stage(str(tmp_path / "01_seed.json"), seed)
    prov = s4_takeover._provenance(str(tmp_path / "01_seed.json"))
    assert prov == {"ptr-label.example": "SCANNER_PTR_LABEL",
                    "real-service.example": "SCANNER_PTR_LABEL"}
    assert "203.0.113.7" not in prov  # an address is never a name


# ---- rate safety -------------------------------------------------------

def test_throttle_paces_each_endpoint_separately():
    """A global bucket cannot see concentration. .com is 39.9% of registrable
    domains and every one of those hits ONE Verisign endpoint; Vercel is 64% of
    the body lane. Polite in aggregate is still abusive to that host."""
    clock = [0.0]
    slept = []

    async def sleep_fn(d):
        slept.append(d)
        clock[0] += d

    t = RegistryThrottle(1000, 2, time_fn=lambda: clock[0], sleep_fn=sleep_fn)

    async def go():
        # Two hits on ONE endpoint must be paced apart...
        async with t.for_url("https://rdap.verisign.com/com/v1/domain/a.com"):
            pass
        async with t.for_url("https://rdap.verisign.com/com/v1/domain/b.com"):
            pass
        first = list(slept)
        # ...while a different endpoint is not held back by it.
        async with t.for_url("https://rdap.other.example/domain/c.io"):
            pass
        return first, list(slept)

    first, after = asyncio.run(go())
    # Same endpoint twice: paced by the per-endpoint cap, 2/s => 500ms.
    assert first and first[-1] == pytest.approx(0.5)
    # A different endpoint waits only the GLOBAL interval (1000/s => 1ms), not
    # the 500ms it would have inherited from a single shared bucket. Both caps
    # are live and they are independent - that is the whole point.
    assert after[len(first):] == [pytest.approx(0.001)]
    assert t.endpoints() == ["rdap.other.example", "rdap.verisign.com"]


# ---- cache -------------------------------------------------------------

def test_cache_serves_a_hit_without_a_request(tmp_path):
    cache = RdapCache(str(tmp_path / "c.json"))
    cache.put("example.com", rdap.REGISTERED)
    client = FakeClient({})  # any request raises
    got = asyncio.run(rdap.lookup("example.com", client, CONTACT,
                                  bootstrap=BOOTSTRAP, cache=cache))
    assert got == rdap.REGISTERED
    assert client.calls == []


def test_a_dark_name_is_never_answered_from_cache(tmp_path):
    """max_age_days=0. The dark set is ~2% of names and is the only actionable
    population; a stale REGISTERED there hides the finding we are hunting."""
    cache = RdapCache(str(tmp_path / "c.json"))
    cache.put("example.com", rdap.REGISTERED)
    client = FakeClient({"https://rdap.example-registry.com/domain/example.com":
                         FakeResponse(404)})
    got = asyncio.run(rdap.lookup("example.com", client, CONTACT,
                                  bootstrap=BOOTSTRAP, cache=cache, max_age_days=0))
    assert got == rdap.UNREGISTERED, "cache overrode a live re-check of a dark name"
    assert cache.get("example.com", 1) == rdap.UNREGISTERED  # and the flip is stored


def test_a_corrupt_cache_is_dropped_not_fatal(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{ not json")
    cache = RdapCache(str(p))
    assert cache.entries == {}


def test_bootstrap_failure_is_not_cached(tmp_path):
    """INCONCLUSIVE from a failed bootstrap fetch is a fact about our request,
    not about the domain - caching it would poison the name for a day."""
    cache = RdapCache(str(tmp_path / "c.json"))
    client = FakeClient({rdap.BOOTSTRAP_URL: FakeResponse(500)})
    got = asyncio.run(rdap.lookup("example.com", client, CONTACT, cache=cache))
    assert got == rdap.INCONCLUSIVE
    assert cache.entries == {}


def test_the_shared_ingress_answer_alone_never_decides(monkeypatch):
    """Unit-level guard on the same regression, from the other direction: rig
    the body lane to always return the unclaimed fingerprint - as the shared
    ingress genuinely does - and confirm the verdict is driven by a request to
    the name under test, not by that constant."""
    async def go():
        asked = []

        async def spy(client, host, contact, bucket, throttle=None):
            asked.append(host)
            return "The deployment could not be found on Vercel", 404

        monkeypatch.setattr(s4_takeover, "_confirm_body", spy)
        dns_live_on_vercel = {"status": "OK", "a": ["203.0.113.10"], "aaaa": [],
                              "cname_chain": ["cname.vercel-dns.com"]}
        verdict, rdap_status = await s4_takeover._build_verdict_for_host(
            "claimed.example", dns_live_on_vercel, None, None, CONTACT, None, {})
        assert asked == ["claimed.example"], "asked the ingress, not the name"
        assert is_claim(verdict) is True     # this rigged body says unclaimed
        assert rdap_status == rdap.NOT_APPLICABLE

    asyncio.run(go())


def test_a_platform_exposed_only_by_the_OTHER_mechanism_is_still_probed(tmp_path):
    """Azure App Service is claim_custom_domain="NO", claim_tenant_slot="HIGH".
    Choosing the mechanism from the arrival shape alone - "has a CNAME, so ask
    about custom domains" - dropped its 11 census names to a clean negative with
    no request. But a freed Azure slot still answers "404 Web Site not found",
    so the name stays in the resolving lane where the dark lane cannot see it,
    and mechanism B is live there.

    Either mechanism produces the same observable, and the probe is the same
    single GET, so the gate is `any mechanism live`, not `the obvious one`.
    """
    _setup(tmp_path, "app.example.com",
           _live_cname("app.example.com", "victim-app.azurewebsites.net"))
    client = FakeClient({"https://app.example.com/": FakeResponse(404, b"404 Web Site not found")})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == ["https://app.example.com/"]
    assert is_claim(rows[0]["verdict"]) is True
    assert rows[0]["verdict"]["confidence"] == "high"


def test_a_freed_slot_that_stops_resolving_is_left_to_the_dark_lane(tmp_path):
    """The converse. `confirmation: target_nxdomain` IS the statement that a
    freed slot stops resolving, so its mechanism B is already the dark lane's
    business. Counting it here would queue Elastic Beanstalk and the Azure
    family for review on the strength of slots that demonstrably still exist -
    their targets resolved, or this name would not be in the resolving lane."""
    _setup(tmp_path, "app.example.com",
           _live_cname("app.example.com", "env.eu-west-2.elasticbeanstalk.com"))
    client = FakeClient({})
    rows = _run(tmp_path, client, degate=True)

    assert client.calls == []
    assert is_claim(rows[0]["verdict"]) is False
    # The property under test is that mechanism B is NOT counted here, and that
    # is now directly visible: `via` names the only route that was scored. Under
    # the old boolean it could only be inferred from review staying False.
    assert rows[0]["verdict"]["claimable"] == {"grade": "NO", "via": "custom_domain", "reason": None}
    # `review` is pinned rather than dropped: it was False and is now True,
    # because nothing was fetched and the slot is therefore unobserved. That is
    # all review means now.
    assert rows[0]["verdict"]["review"] is True
