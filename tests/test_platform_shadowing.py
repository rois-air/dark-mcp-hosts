"""match_cname credits the LAST hop of a CNAME chain, so a name that reaches its
real platform through a CDN is credited to the CDN instead.

Three zones are affected today (956 rows): Alpic -> Amazon CloudFront,
Azure App Service -> Azure VM, Azure API Management -> Azure VM.

The decision was to leave match_cname alone and fix the attribution in DISPLAY.
That is only safe while the mis-credit cannot change what the pipeline decides,
and two of the three pairs DO change it - the credited entry says
settled_negative where the correct entry says possible. What makes it safe today
is empirical, not structural: 339 unique hosts are credited through a chain, and
297 are settled by occupancy (read before any grade), 40 are already in review,
2 are dark and graded via rdap rather than a platform mechanism. None of that
survives a shadowed name going dark AND unoccupied.

So these tests pin the asymmetry rather than assert it away. If a platforms.json
edit makes a pair agree, the test that says it disagrees fails loudly, and
whoever made the edit gets to decide whether the display fix is still needed.
Offline: reads platforms.json, no network, no clock.
"""
import pytest

from darkhosts.platforms import PLATFORMS, mechanism_value
from darkhosts.stages.s4_takeover import _mechanisms, _possible, _settled_negative

# Any host and chain will do - neither predicate looks at the strings except
# through mechanism_value, and none of these platforms is host-conditional the
# way Heroku's Review Apps are. Deliberately not a real third-party name.
HOST = "name.example.test"
CHAIN = ["hop.example.test"]

BY_NAME = {p["platform"]: p for p in PLATFORMS}


def outcome(platform_name):
    platform = BY_NAME[platform_name]

    def mech(name):
        return mechanism_value(platform, name, HOST)

    return (_possible(mech, CHAIN, platform),
            _settled_negative(CHAIN, platform, mech))


@pytest.mark.parametrize("true_platform, credited_platform", [
    ("Alpic", "Amazon CloudFront"),
    ("Azure App Service", "Azure VM"),
])
def test_mis_credit_suppresses_a_reachable_mechanism(true_platform, credited_platform):
    """The credited CDN entry settles these negative; the correct entry does not.

    This is the suppression the display fix exists to keep visible. It is
    latent - today's rows are occupied, and occupancy is read first - but a
    shadowed name that goes dark and unoccupied would be graded by the CDN
    entry and dropped.
    """
    assert outcome(true_platform) == (True, False)
    assert outcome(credited_platform) == (False, True)


def test_azure_api_management_pair_is_genuinely_identical():
    """The third zone is NOT a suppression, and the reason is specific:
    both entries carry target_nxdomain, so _mechanisms returns custom_domain
    alone for each and there is no tenant_slot grade left to lose."""
    assert outcome("Azure API Management") == outcome("Azure VM") == (False, True)
    for name in ("Azure API Management", "Azure VM"):
        assert BY_NAME[name].get("target_nxdomain") is True
        assert _mechanisms(CHAIN, BY_NAME[name]) == ("claim_custom_domain",)


def test_a_chain_does_not_by_itself_force_one_mechanism():
    """Guards the reading that made me call the suppression harmless: that a
    CNAME chain forces claim_custom_domain, leaving tenant_slot unreachable.
    It does not - `mechanism` at the top of _judge is only the display label.
    What narrows the pair to one is target_nxdomain."""
    assert _mechanisms(CHAIN, BY_NAME["Azure App Service"]) == (
        "claim_custom_domain", "claim_tenant_slot")
    assert BY_NAME["Azure App Service"].get("target_nxdomain") in (None, False)
    # ...and with no chain at all it is the other single mechanism.
    assert _mechanisms([], BY_NAME["Azure App Service"]) == ("claim_tenant_slot",)
