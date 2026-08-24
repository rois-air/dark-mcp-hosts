"""NamecheapClient (acquire.py, T37) against recorded Namecheap XML fixtures.

The injected piece is the HTTP transport, not the client: FakeHTTP below
returns canned fixture bodies keyed on the Command query param, so every
XML-parsing branch in NamecheapClient (getList, check - standard/premium/
unavailable/unsupported-TLD/other-error, getPricing, create) is exercised
against a real recorded response shape, entirely offline.
"""
import os

import pytest

import acquire

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "namecheap")


def _load(name):
    with open(os.path.join(FIXTURES, name)) as f:
        return f.read()


class _FakeResponse:
    def __init__(self, text):
        self.text = text


class FakeHTTP:
    """command -> fixture filename. Records every call for assertions."""

    def __init__(self, by_command):
        self._by_command = by_command
        self.calls = []

    def get(self, url, params=None):
        self.calls.append((url, dict(params or {})))
        command = (params or {}).get("Command")
        return _FakeResponse(_load(self._by_command[command]))


def _client(by_command):
    http = FakeHTTP(by_command)
    return acquire.NamecheapClient(http, api_user="u", api_key="k",
                                   username="u", client_ip="203.0.113.1"), http


def test_get_list_returns_the_held_domain_names():
    client, http = _client({"namecheap.domains.getList": "getlist_ok.xml"})
    assert client.get_list() == {"held.example", "also-held.example"}
    assert http.calls[0][1]["ApiUser"] == "u"


def test_quote_standard_available_domain_fetches_pricing_for_price():
    client, http = _client({
        "namecheap.domains.check": "check_available.xml",
        "namecheap.users.getPricing": "pricing_register.xml",
    })
    quote = client.quote("gone.example")
    assert quote == {"tld_supported": True, "available": True, "price": 12.98}
    commands = [c[1]["Command"] for c in http.calls]
    assert commands == ["namecheap.domains.check", "namecheap.users.getPricing"]


def test_quote_premium_domain_uses_the_premium_price_no_pricing_call():
    client, http = _client({"namecheap.domains.check": "check_premium.xml"})
    quote = client.quote("premium.example")
    assert quote == {"tld_supported": True, "available": True, "price": 450.00}
    assert len(http.calls) == 1  # never asked getPricing - the check answer had a price


def test_quote_unavailable_domain_has_no_price_and_is_not_a_tld_problem():
    client, _ = _client({"namecheap.domains.check": "check_unavailable.xml"})
    quote = client.quote("taken.example")
    assert quote == {"tld_supported": True, "available": False, "price": None}


def test_quote_unsupported_tld_reports_tld_not_supported():
    client, _ = _client({"namecheap.domains.check": "check_unsupported_tld_error.xml"})
    quote = client.quote("gone.invalidtld")
    assert quote == {"tld_supported": False, "available": False, "price": None}


def test_quote_other_registrar_error_is_not_swallowed_as_tld_unsupported():
    client, _ = _client({"namecheap.domains.check": "check_other_error.xml"})
    with pytest.raises(acquire.NamecheapError):
        client.quote("gone.example")


def test_create_returns_the_charged_amount():
    client, http = _client({"namecheap.domains.create": "create_ok.xml"})
    result = client.create("gone.example", 1, {"FirstName": "A", "LastName": "B"})
    assert result["charged_amount"] == 12.98
    assert result["domain_id"] == "55001"
    params = http.calls[0][1]
    assert params["RegistrantFirstName"] == "A"
    assert params["TechFirstName"] == "A"
    assert params["AdminLastName"] == "B"
    assert params["AuxBillingLastName"] == "B"
    assert params["AddFreeWhoisguard"] == "yes"
    assert params["WGEnabled"] == "yes"
    assert params["Years"] == 1
