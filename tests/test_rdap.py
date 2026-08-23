import asyncio
import datetime

import dns.resolver
import pytest

from darkhosts import rdap

CONTACT = "researcher@example.com"

BOOTSTRAP = {
    "services": [
        [["com", "net"], ["https://rdap.example-registry.test/"]],
    ]
}


class FakeResponse:
    def __init__(self, status_code, json_data=None):
        self.status_code = status_code
        self._json_data = json_data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"status {self.status_code}")

    def json(self):
        return self._json_data


class FakeClient:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        return self._responses.pop(0)


class NoThrottle:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class SlowClient:
    """Like FakeClient, but yields to the event loop before answering - so two
    lookups racing for the same domain actually interleave instead of one
    running start-to-finish before the other is scheduled at all."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        await asyncio.sleep(0)
        return self._responses.pop(0)


class GatedClient:
    """get() for `gated_url` blocks on an asyncio.Event until released, so a
    test can prove a concurrent request for a DIFFERENT domain was issued
    while the gated one is still waiting."""

    def __init__(self, gated_url, gate, responses):
        self.gated_url = gated_url
        self.gate = gate
        self._responses = dict(responses)
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        if url == self.gated_url:
            await self.gate.wait()
        return self._responses[url]


def _lookup(domain, responses, bootstrap=BOOTSTRAP):
    client = FakeClient(responses)

    async def _run():
        return await rdap.lookup(
            domain, client, CONTACT, bootstrap=bootstrap, bucket=NoThrottle()
        )

    return asyncio.run(_run()), client


def test_404_is_unregistered():
    result, client = _lookup("example.com", [FakeResponse(404)])

    assert result == rdap.UNREGISTERED
    assert client.calls == ["https://rdap.example-registry.test/domain/example.com"]


def test_200_is_registered():
    result, _ = _lookup("example.com", [FakeResponse(200, {"handle": "EXAMPLE"})])

    assert result == rdap.REGISTERED


def test_unsupported_tld_is_inconclusive_never_unregistered():
    result, client = _lookup("example.io", [], bootstrap={"services": []})

    assert result == rdap.INCONCLUSIVE
    assert client.calls == []  # no RDAP endpoint for this TLD - never queried


def test_other_status_is_inconclusive():
    result, _ = _lookup("example.com", [FakeResponse(500)])

    assert result == rdap.INCONCLUSIVE


def test_network_error_is_inconclusive_never_unregistered():
    class BoomClient:
        async def get(self, url, headers=None):
            raise ConnectionError("boom")

    async def _run():
        return await rdap.lookup(
            "example.com", BoomClient(), CONTACT, bootstrap=BOOTSTRAP, bucket=NoThrottle()
        )

    assert asyncio.run(_run()) == rdap.INCONCLUSIVE


def test_lookup_never_returns_not_asked_across_every_branch():
    """NOT_ASKED is a caller-only status (T27): lookup() actually asks a
    registry (or DNS) on every branch it can take, so it must never be the
    thing that comes back - only INCONCLUSIVE means "asked, no usable answer".
    """
    outcomes = {
        "found": _lookup("example.com", [FakeResponse(404)])[0],
        "registered": _lookup("example.com", [FakeResponse(200, {"handle": "X"})])[0],
        "no_rdap_for_tld": _lookup("example.io", [], bootstrap={"services": []})[0],
        "bad_status": _lookup("example.com", [FakeResponse(500)])[0],
    }

    class BoomClient:
        async def get(self, url, headers=None):
            raise ConnectionError("boom")

    async def _boom():
        return await rdap.lookup(
            "example.com", BoomClient(), CONTACT, bootstrap=BOOTSTRAP, bucket=NoThrottle()
        )

    outcomes["request_exception"] = asyncio.run(_boom())

    async def _no_bootstrap():
        return await rdap.lookup(
            "example.com", BoomClient(), CONTACT, bootstrap=None, bucket=NoThrottle()
        )

    outcomes["bootstrap_fetch_failure"] = asyncio.run(_no_bootstrap())

    assert rdap.NOT_ASKED not in outcomes.values()


def test_missing_bootstrap_is_fetched_via_injected_client():
    class BootstrapClient:
        def __init__(self):
            self.calls = []

        async def get(self, url, headers=None):
            self.calls.append(url)
            if url == rdap.BOOTSTRAP_URL:
                return FakeResponse(200, BOOTSTRAP)
            return FakeResponse(404)

    client = BootstrapClient()

    async def _run():
        return await rdap.lookup(
            "example.com", client, CONTACT, bootstrap=None, bucket=NoThrottle()
        )

    assert asyncio.run(_run()) == rdap.UNREGISTERED
    assert client.calls == [
        rdap.BOOTSTRAP_URL,
        "https://rdap.example-registry.test/domain/example.com",
    ]


class _FakeResolver:
    """resolve(name, 'NS') -> records list, or raises the planned exception.

    Takes a {name: outcome} map because the no-RDAP path asks two questions -
    "does this TLD exist in the root?" and then "is this domain delegated?" -
    and they must be answerable differently. `default` covers unlisted names.
    """

    def __init__(self, outcomes, default=None):
        if not isinstance(outcomes, dict):
            outcomes = {"__all__": outcomes}
        self._outcomes = outcomes
        self._default = default
        self.calls = []

    async def resolve(self, name, rdtype):
        self.calls.append((name, rdtype))
        outcome = self._outcomes.get(
            "__all__", self._outcomes.get(name, self._default)
        )
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is None:
            raise dns.resolver.NXDOMAIN()
        return outcome


# A TLD that is really in the root: every no-RDAP test needs one, because a
# domain under a non-existent TLD is now a separate (INCONCLUSIVE) case.
_ROOT_NS = ["a.nic.example.", "b.nic.example."]


def _lookup_no_rdap(domain, resolver):
    async def _run():
        return await rdap.lookup(
            domain, FakeClient([]), CONTACT, bootstrap={"services": []},
            bucket=NoThrottle(), resolver=resolver,
        )
    return asyncio.run(_run())


def test_no_rdap_tld_with_ns_records_is_registered():
    resolver = _FakeResolver({"io": _ROOT_NS, "example.io": ["ns1.example.net."]})
    assert _lookup_no_rdap("example.io", resolver) == rdap.REGISTERED
    # the root is asked first, then the domain
    assert resolver.calls == [("io", "NS"), ("example.io", "NS")]


def test_no_rdap_tld_nxdomain_is_unregistered():
    resolver = _FakeResolver({"io": _ROOT_NS, "free.io": dns.resolver.NXDOMAIN()})
    assert _lookup_no_rdap("free.io", resolver) == rdap.UNREGISTERED


def test_no_rdap_tld_timeout_is_inconclusive():
    import dns.exception
    resolver = _FakeResolver({"io": _ROOT_NS, "flaky.io": dns.exception.Timeout()})
    assert _lookup_no_rdap("flaky.io", resolver) == rdap.INCONCLUSIVE


def test_domain_under_a_nonexistent_tld_is_inconclusive_not_unregistered():
    """The census fired `takeoverable: true, confidence: high` on
    demografix.proxy. There is no `.proxy` TLD - it is an internal naming
    convention that leaked into a TLS SAN - so the NS probe returns NXDOMAIN
    for the same reason it would for a genuinely free name, and the old code
    could not tell them apart. Nothing under a TLD that does not exist can
    ever be registered, so this must never read as an acquirable domain.
    """
    resolver = _FakeResolver({}, default=dns.resolver.NXDOMAIN())
    assert _lookup_no_rdap("demografix.proxy", resolver) == rdap.INCONCLUSIVE
    # and it must not go on to ask about the domain itself - the TLD settled it
    assert resolver.calls == [("proxy", "NS")]


def test_unknown_root_status_never_guesses_unregistered():
    # SERVFAIL/timeout resolving the TLD means we do not know whether the TLD
    # exists; that is not licence to fall through to the domain probe.
    import dns.exception
    resolver = _FakeResolver({"weird": dns.exception.Timeout()})
    assert _lookup_no_rdap("host.weird", resolver) == rdap.INCONCLUSIVE


def test_no_rdap_tld_without_resolver_stays_inconclusive():
    # the fallback is opt-in: no resolver -> never a DNS guess
    result, client = _lookup("example.io", [], bootstrap={"services": []})
    assert result == rdap.INCONCLUSIVE
    assert client.calls == []


def test_contact_without_at_raises_before_any_request():
    class ExplodingClient:
        async def get(self, url, headers=None):
            raise AssertionError("should never be called")

    async def _run():
        return await rdap.lookup(
            "example.com", ExplodingClient(), "not-an-email",
            bootstrap=BOOTSTRAP, bucket=NoThrottle(),
        )

    with pytest.raises(ValueError):
        asyncio.run(_run())


# ---------------------------------------------------------------------------
# Lifecycle: what the 200 actually said, not just that it was a 200.
#
# A domain in redemption or pendingDelete is out of the zone already, so it
# reaches us as NXDOMAIN and lands in the dark population - and RDAP answers 200
# for it, so the four-value status calls it REGISTERED and we drop it as
# uninteresting. It is the population that becomes purchasable in 5-35 days.
# ---------------------------------------------------------------------------

# A future date, so "expiration in the past" tests cannot pass by accident, and
# a long-past one, so they cannot fail when the suite is run in 2027.
FUTURE = "2099-04-01T00:00:00Z"
PAST = "1999-04-01T00:00:00Z"


def _domain_object(status=None, events=None):
    payload = {"objectClassName": "domain", "ldhName": "example.com"}
    if status is not None:
        payload["status"] = status
    if events is not None:
        payload["events"] = events
    return payload


def _lookup_with_details(payload, status_code=200, **kw):
    """(status string, details dict) for one RDAP answer."""
    details = {}
    client = FakeClient([FakeResponse(status_code, payload)])

    async def _run():
        return await rdap.lookup("example.com", client, CONTACT,
                                 bootstrap=BOOTSTRAP, bucket=NoThrottle(),
                                 details=details, **kw)

    return asyncio.run(_run()), details


def test_a_normal_registered_domain_reports_no_lifecycle_flag():
    status, details = _lookup_with_details(_domain_object(
        status=["client transfer prohibited", "clientUpdateProhibited"],
        events=[{"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": FUTURE}]))

    assert status == rdap.REGISTERED
    assert details["epp_statuses"] == ["client transfer prohibited",
                                       "client update prohibited"]
    assert details["events"]["expiration"] == FUTURE
    assert details["events"]["last_changed"] == "2025-01-01T00:00:00Z"
    life = rdap.lifecycle(details)
    assert life["pending_release"] is False
    assert life["pending_release_reasons"] == []


def test_redemption_period_is_registered_and_pending_release():
    """The four-value contract must not move: this domain IS registered today.
    What changes is that we now also record that it stops being registered."""
    status, details = _lookup_with_details(
        _domain_object(status=["redemption period"],
                       events=[{"eventAction": "expiration", "eventDate": FUTURE}]))

    assert status == rdap.REGISTERED
    life = rdap.lifecycle(details)
    assert life["pending_release"] is True
    assert life["pending_release_reasons"] == ["redemption_period"]


def test_pending_delete_is_pending_release():
    _, details = _lookup_with_details(_domain_object(status=["pendingDelete"]))

    assert rdap.lifecycle(details)["pending_release_reasons"] == ["pending_delete"]


@pytest.mark.parametrize("spelling", [
    "redemptionPeriod",     # the EPP spelling
    "redemption period",    # the RFC 9083 spelling
    "Redemption Period",    # seen in the wild
    "REDEMPTION PERIOD",
    "redemption-period",
])
def test_every_spelling_of_redemption_folds_onto_the_same_signal(spelling):
    """Registries are inconsistent about case and spacing. A set lookup on the
    raw string catches one spelling in five and silently drops the rest."""
    _, details = _lookup_with_details(_domain_object(status=[spelling]))

    assert details["epp_statuses"] == ["redemption period"]
    assert rdap.lifecycle(details)["pending_release_reasons"] == ["redemption_period"]


def test_an_expiration_already_in_the_past_is_pending_release():
    _, details = _lookup_with_details(_domain_object(
        status=["ok"], events=[{"eventAction": "expiration", "eventDate": PAST}]))

    assert rdap.lifecycle(details)["pending_release_reasons"] == ["expiration_passed"]


def test_an_expiration_still_ahead_is_not_a_signal():
    _, details = _lookup_with_details(_domain_object(
        status=["ok"], events=[{"eventAction": "expiration", "eventDate": FUTURE}]))

    assert rdap.lifecycle(details)["pending_release"] is False


def test_both_signals_are_reported_not_just_the_first():
    _, details = _lookup_with_details(_domain_object(
        status=["pendingDelete"],
        events=[{"eventAction": "expiration", "eventDate": PAST}]))

    assert rdap.lifecycle(details)["pending_release_reasons"] == [
        "expiration_passed", "pending_delete"]


@pytest.mark.parametrize("status", ["client hold", "serverHold", "inactive",
                                    "pending transfer"])
def test_a_suspension_is_not_a_countdown(status):
    """Deliberately conservative: hold is reversible by the registrant, inactive
    is a nameserver configuration, and a transfer changes who holds the name,
    not whether it is held. None of them end in the domain becoming buyable."""
    _, details = _lookup_with_details(_domain_object(status=[status]))

    assert rdap.lifecycle(details)["pending_release"] is False


def test_a_domain_object_with_no_status_and_no_events_does_not_crash():
    """Many registries publish neither array. That is a normal 200, and the
    empty lifecycle it produces means "the registry said nothing", which is a
    different fact from "we never got an answer"."""
    status, details = _lookup_with_details(_domain_object())

    assert status == rdap.REGISTERED
    assert details == {"epp_statuses": [], "events": {}}
    assert rdap.lifecycle(details) == {
        "epp_statuses": [], "events": {}, "pending_release": False,
        "pending_release_reasons": []}


@pytest.mark.parametrize("payload", [None, "<html>rate limited</html>", [],
                                     {"status": "redemptionPeriod"},
                                     {"events": [None, {"eventAction": "expiration"}]}])
def test_a_malformed_200_still_answers_the_registration_question(payload):
    """A registry that answers 200 with HTML, with a JSON array, or with a bare
    string where an array belongs has still told us the name is registered. The
    body must never cost us the status."""
    status, details = _lookup_with_details(payload)

    assert status == rdap.REGISTERED
    # Nothing usable was in the body, so nothing may be claimed from it.
    life = rdap.lifecycle(details)
    assert life is None or life["pending_release_reasons"] == []


def test_an_unparseable_expiration_date_is_not_evidence():
    _, details = _lookup_with_details(_domain_object(
        events=[{"eventAction": "expiration", "eventDate": "whenever"}]))

    assert rdap.lifecycle(details)["pending_release"] is False


def test_a_404_leaves_the_details_untouched():
    status, details = _lookup_with_details(None, status_code=404)

    assert status == rdap.UNREGISTERED
    # No domain object exists for an unregistered name, and None (not {}) is how
    # a caller tells "nothing was parsed" from "the registry published nothing".
    assert details == {}
    assert rdap.lifecycle(details) is None


def test_a_naive_expiration_date_is_read_as_utc():
    # Some servers omit the offset entirely. Assuming UTC is the only reading
    # that cannot silently shift a date across the boundary by a whole day.
    assert rdap.pending_release_reasons(
        {"events": {"expiration": "1999-04-01T00:00:00"}}) == ["expiration_passed"]


def test_a_second_dark_name_on_the_same_domain_sees_the_same_lifecycle():
    """125 dark names once shared one registrable domain. The in-process cache
    dedupes the request (see RdapCache.fresh) - it must dedupe the lifecycle
    with it, or name #1 reports redemption and names #2..125 report nothing."""
    from darkhosts.rdap_cache import RdapCache

    cache = RdapCache(path="/nonexistent/never-written.json")
    client = FakeClient([FakeResponse(200, _domain_object(status=["redemptionPeriod"]))])

    async def _run(details):
        return await rdap.lookup("example.com", client, CONTACT, bootstrap=BOOTSTRAP,
                                 bucket=NoThrottle(), cache=cache, max_age_days=0,
                                 details=details)

    first, second = {}, {}
    assert asyncio.run(_run(first)) == rdap.REGISTERED
    assert asyncio.run(_run(second)) == rdap.REGISTERED
    assert len(client.calls) == 1          # one request, as before
    assert second == first                 # ...and one lifecycle, twice
    assert rdap.lifecycle(second)["pending_release"] is True


def test_a_previous_runs_cached_status_carries_no_lifecycle():
    """The on-disk cache stores {status, checked_at} only, so a cross-run hit
    can answer "registered" and nothing else. It must report that as unknown
    (None) rather than as an absence of lifecycle events."""
    from darkhosts.rdap_cache import RdapCache

    cache = RdapCache(path="/nonexistent/never-written.json")
    cache.entries["example.com"] = {
        "status": rdap.REGISTERED,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    details = {}

    async def _run():
        return await rdap.lookup("example.com", FakeClient([]), CONTACT,
                                 bootstrap=BOOTSTRAP, bucket=NoThrottle(),
                                 cache=cache, details=details)

    assert asyncio.run(_run()) == rdap.REGISTERED
    assert rdap.lifecycle(details) is None


# ---------------------------------------------------------------------------
# T29: two concurrent lookups for the same domain must not race to the
# registry and record two different answers. cache.get()/cache.put() straddle
# an await, so a naive check-then-act lets both coroutines see a miss.
# ---------------------------------------------------------------------------

def test_concurrent_lookups_for_the_same_domain_share_one_request():
    from darkhosts.rdap_cache import RdapCache

    cache = RdapCache(path="/nonexistent/never-written.json")
    client = SlowClient([FakeResponse(404)])  # only ONE answer available

    async def _run():
        return await asyncio.gather(
            rdap.lookup("race.com", client, CONTACT, bootstrap=BOOTSTRAP,
                       bucket=NoThrottle(), cache=cache),
            rdap.lookup("race.com", client, CONTACT, bootstrap=BOOTSTRAP,
                       bucket=NoThrottle(), cache=cache),
        )

    first, second = asyncio.run(_run())

    assert first == second == rdap.UNREGISTERED
    assert len(client.calls) == 1


def test_concurrent_lookups_for_different_domains_do_not_block_each_other():
    from darkhosts.rdap_cache import RdapCache

    cache = RdapCache(path="/nonexistent/never-written.json")
    a_url = "https://rdap.example-registry.test/domain/a.com"
    b_url = "https://rdap.example-registry.test/domain/b.com"
    gate = asyncio.Event()
    client = GatedClient(a_url, gate, {
        a_url: FakeResponse(404),
        b_url: FakeResponse(200, {"handle": "B"}),
    })

    async def _run():
        task_a = asyncio.ensure_future(rdap.lookup(
            "a.com", client, CONTACT, bootstrap=BOOTSTRAP, bucket=NoThrottle(),
            cache=cache))
        await asyncio.sleep(0)  # let a.com's request start and block on the gate
        assert client.calls == [a_url]

        result_b = await rdap.lookup(
            "b.com", client, CONTACT, bootstrap=BOOTSTRAP, bucket=NoThrottle(),
            cache=cache)
        assert client.calls == [a_url, b_url]  # b.com was never held up by a.com

        gate.set()
        result_a = await task_a
        return result_a, result_b

    result_a, result_b = asyncio.run(_run())

    assert result_a == rdap.UNREGISTERED
    assert result_b == rdap.REGISTERED


def test_an_in_flight_lookup_that_raises_does_not_poison_the_domain():
    from darkhosts.rdap_cache import RdapCache

    cache = RdapCache(path="/nonexistent/never-written.json")

    async def _run():
        with pytest.raises(ValueError):
            # An invalid contact raises INSIDE the locked section (headers are
            # built there), which must not leave the domain's lock held.
            await rdap.lookup("example.com", FakeClient([]), "not-an-email",
                              bootstrap=BOOTSTRAP, bucket=NoThrottle(), cache=cache)
        return await rdap.lookup(
            "example.com", FakeClient([FakeResponse(404)]), CONTACT,
            bootstrap=BOOTSTRAP, bucket=NoThrottle(), cache=cache)

    assert asyncio.run(_run()) == rdap.UNREGISTERED


def test_dark_name_max_age_zero_still_ignores_a_previous_runs_cache_entry_under_the_lock():
    """The concurrency fix must not reopen the max_age_days=0 hole it sits next
    to: a stale REGISTERED entry from a previous run must still be re-asked for
    a DNS-dark name, lock or no lock."""
    from darkhosts.rdap_cache import RdapCache

    cache = RdapCache(path="/nonexistent/never-written.json")
    cache.entries["stale.com"] = {
        "status": rdap.REGISTERED,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    client = FakeClient([FakeResponse(404)])

    async def _run():
        return await rdap.lookup("stale.com", client, CONTACT, bootstrap=BOOTSTRAP,
                                 bucket=NoThrottle(), cache=cache, max_age_days=0)

    assert asyncio.run(_run()) == rdap.UNREGISTERED
    assert client.calls == ["https://rdap.example-registry.test/domain/stale.com"]
