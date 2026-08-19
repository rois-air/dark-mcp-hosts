import os

from darkhosts import platforms
from darkhosts.platforms import PLATFORMS, auto_confirmable, match_body, match_cname

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "http_bodies")

REQUIRED_KEYS = {"platform", "cname_patterns", "body_fingerprint", "confirmation",
                 "claim_custom_domain", "claim_tenant_slot", "caveat"}
MECHANISMS = ("claim_custom_domain", "claim_tenant_slot")


def _read_fixture(name):
    with open(os.path.join(FIXTURE_DIR, name), encoding="utf-8") as f:
        return f.read()


def test_match_cname_custom_domain_claimable_platform_says_so():
    """Was test_match_cname_vulnerable_platform_reports_vulnerable_true. The
    single `vulnerable` boolean is gone: it was a denormalised copy of
    `confirmation` and conflated two different takeover mechanisms. Vercel is
    claimable by MECHANISM A specifically - Vercel demands a TXT verification
    only when the domain is still in use by another Vercel account - so that is
    the field asserted."""
    platform = match_cname("foo.vercel.app")
    assert platform is not None
    assert platform["platform"] == "Vercel"
    assert platform["claim_custom_domain"] is True


def test_match_cname_no_match_returns_none():
    assert match_cname("foo.example.com") is None


def test_match_body_not_claimable_platform_says_the_custom_domain_lane_is_shut():
    """Was test_match_body_not_claimable_platform_reports_vulnerable_false. Same
    claim, now on the field that actually carries it: Fastly refuses a domain
    owned by another customer without a DNS challenge or a trusted certificate,
    which is a mechanism-A statement."""
    platform, snippet = match_body("Fastly error: unknown domain, service not found")
    assert platform is not None
    assert platform["platform"] == "Fastly"
    assert platform["claim_custom_domain"] is False
    assert snippet in "Fastly error: unknown domain, service not found"


def test_match_body_no_match_returns_none_none():
    platform, snippet = match_body("hello world")
    assert platform is None
    assert snippet is None


def test_fixture_bodies_match_expected_platform_on_body_and_cname_lanes():
    cases = [
        ("vercel_404.html", "foo.vercel.app", "Vercel"),
        ("s3_no_bucket.xml", "my-bucket.s3.amazonaws.com", "Amazon S3"),
        ("fastly_unknown_domain.html", "x.fastly.net", "Fastly"),
    ]
    for filename, cname_target, expected_platform in cases:
        body = _read_fixture(filename)

        body_platform, snippet = match_body(body)
        assert body_platform is not None, filename
        assert body_platform["platform"] == expected_platform, filename
        assert snippet in body

        cname_platform = match_cname(cname_target)
        assert cname_platform is not None, filename
        assert cname_platform["platform"] == expected_platform, filename


def test_duckdns_is_unknown_on_the_tenant_slot_not_asserted_claimable():
    """Was test_duckdns_open_registration_is_vulnerable, which asserted
    `vulnerable is True` on the strength of a caveat nobody had sourced. The
    duckdns.org site documents that anyone can get A subdomain; it says nothing
    about a released subdomain returning to the pool, and that is the whole
    question. Unknown, so `null` - which stage 4 routes to review."""
    platform = match_cname("abandoned.duckdns.org")
    assert platform is not None
    assert platform["platform"] == "DuckDNS"
    assert platform["claim_tenant_slot"] is None


def test_azure_container_apps_labelled_but_not_takeoverable():
    # real census shape: the env hash makes the default FQDN unguessable
    platform = match_cname("bluestone-1842589c.westeurope.azurecontainerapps.io")
    assert platform is not None
    assert platform["platform"] == "Azure Container Apps"
    # Recognised, not a takeover - and now on the field that says why: the
    # environment identifier in the FQDN is not attacker-suppliable.
    assert platform["claim_tenant_slot"] is False


def test_confirmation_no_longer_dictates_whether_a_platform_is_claimable():
    """Was test_not_claimable_and_manual_platforms_are_never_vulnerable, which
    enforced exactly the conflation this schema exists to break: `vulnerable`
    equalled `confirmation in {body, target_nxdomain}` for all 73 entries, so
    it answered "can we confirm this automatically", not "is it exploitable".
    The two are now independent, and the proof is that at least one
    manual/not_claimable platform is claimable by one of the mechanisms -
    Cloudflare Pages and Render both free their tenant slot on delete."""
    claimable_but_unconfirmable = [
        p["platform"] for p in PLATFORMS
        if p["confirmation"] in {"not_claimable", "manual"}
        and (p["claim_custom_domain"] or p["claim_tenant_slot"])
    ]
    assert "Cloudflare Pages" in claimable_but_unconfirmable
    assert "Render" in claimable_but_unconfirmable


def test_auto_confirmable_is_what_the_retired_vulnerable_flag_meant():
    """`vulnerable` was a denormalised copy of `confirmation`. Nothing is lost by
    deleting it because this predicate reproduces it exactly, and naming it says
    what it was actually for."""
    for platform in PLATFORMS:
        expected = platform["confirmation"] in {"body", "target_nxdomain"}
        assert auto_confirmable(platform) is expected, platform["platform"]


def test_every_entry_answers_both_mechanisms_and_cites_any_answer_it_gives():
    """The schema-integrity rule that keeps this file honest: a mechanism is
    true, false, or an explicit `null`, and any non-null value names the source
    it came from. `null` is a respectable answer; an uncited `true`/`false` is
    not."""
    for platform in PLATFORMS:
        values = [platform[m] for m in MECHANISMS]
        for mechanism, value in zip(MECHANISMS, values):
            assert value in (True, False, None), (platform["platform"], mechanism)
        if any(v is not None for v in values):
            evidence = platform.get("claim_evidence")
            assert isinstance(evidence, str) and evidence.strip(), platform["platform"]
        else:
            # Nothing asserted, so nothing to cite - but the caveat has to say
            # why, or the entry is silently undecided.
            assert "claim_evidence" not in platform, platform["platform"]
            assert platform["caveat"], platform["platform"]


def test_platforms_json_every_record_has_required_keys():
    assert PLATFORMS, "platforms.json must not be empty"
    for platform in PLATFORMS:
        assert REQUIRED_KEYS.issubset(platform.keys()), platform


def test_loader_makes_no_network_calls():
    import inspect

    source = inspect.getsource(platforms)
    assert "requests" not in source
    assert "httpx" not in source
    assert "urllib" not in source
    assert "socket" not in source
