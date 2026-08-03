import asyncio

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
