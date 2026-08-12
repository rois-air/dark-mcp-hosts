import asyncio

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
