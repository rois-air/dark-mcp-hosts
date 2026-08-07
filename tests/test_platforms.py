import os

from darkhosts import platforms
from darkhosts.platforms import PLATFORMS, match_body, match_cname

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "http_bodies")

REQUIRED_KEYS = {"platform", "cname_patterns", "body_fingerprint", "confirmation", "vulnerable", "caveat"}


def _read_fixture(name):
    with open(os.path.join(FIXTURE_DIR, name), encoding="utf-8") as f:
        return f.read()


def test_match_cname_vulnerable_platform_reports_vulnerable_true():
    platform = match_cname("foo.vercel.app")
    assert platform is not None
    assert platform["platform"] == "Vercel"
    assert platform["vulnerable"] is True


def test_match_cname_no_match_returns_none():
    assert match_cname("foo.example.com") is None


def test_match_body_not_claimable_platform_reports_vulnerable_false():
    platform, snippet = match_body("Fastly error: unknown domain, service not found")
    assert platform is not None
    assert platform["platform"] == "Fastly"
    assert platform["vulnerable"] is False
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


def test_duckdns_open_registration_is_vulnerable():
    platform = match_cname("abandoned.duckdns.org")
    assert platform is not None
    assert platform["platform"] == "DuckDNS"
    assert platform["vulnerable"] is True


def test_azure_container_apps_labelled_but_not_takeoverable():
    # real census shape: the env hash makes the default FQDN unguessable
    platform = match_cname("bluestone-1842589c.westeurope.azurecontainerapps.io")
    assert platform is not None
    assert platform["platform"] == "Azure Container Apps"
    assert platform["vulnerable"] is False  # recognised, not a takeover


def test_not_claimable_and_manual_platforms_are_never_vulnerable():
    for platform in PLATFORMS:
        if platform["confirmation"] in {"not_claimable", "manual"}:
            assert platform["vulnerable"] is False, platform["platform"]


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
