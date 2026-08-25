import os

from darkhosts import platforms
import pytest

from darkhosts.platforms import (PLATFORMS, auto_confirmable, body_matches,
                                 match_cname)


def _platform(name):
    return next(p for p in PLATFORMS if p["platform"] == name)

FIXTURE_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "http_bodies")

REQUIRED_KEYS = {"platform", "cname_patterns", "body_fingerprint",
                 "claim_custom_domain", "claim_tenant_slot", "caveat"}
GRADES = {"HIGH", "MEDIUM", "LOW", "NO", "UNKNOWN"}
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
    assert platform["claim_custom_domain"] == "HIGH"


def test_match_cname_no_match_returns_none():
    assert match_cname("foo.example.com") is None


def test_body_match_not_claimable_platform_says_the_custom_domain_lane_is_shut():
    """Was test_match_body_not_claimable_platform_reports_vulnerable_false. Same
    claim, now on the field that actually carries it: Fastly refuses a domain
    owned by another customer without a DNS challenge or a trusted certificate,
    which is a mechanism-A statement."""
    fastly = _platform("Fastly")
    assert body_matches("Fastly error: unknown domain, service not found", fastly)
    assert fastly["claim_custom_domain"] == "NO"


def test_body_matches_is_false_for_a_page_no_platform_serves():
    for platform in PLATFORMS:
        assert body_matches("hello world", platform) is False, platform["platform"]


def test_fixture_bodies_match_expected_platform_on_body_and_cname_lanes():
    cases = [
        ("vercel_404.html", "foo.vercel.app", "Vercel"),
        ("s3_no_bucket.xml", "my-bucket.s3.amazonaws.com", "Amazon S3"),
        ("fastly_unknown_domain.html", "x.fastly.net", "Fastly"),
    ]
    for filename, cname_target, expected_platform in cases:
        body = _read_fixture(filename)

        cname_platform = match_cname(cname_target)
        assert cname_platform is not None, filename
        assert cname_platform["platform"] == expected_platform, filename
        # The judge's actual question: does the body confirm the platform the
        # CNAME already named. NOT "which platform is this?" - the S3 fixture
        # answers that ambiguously, because Google Cloud Storage speaks the same
        # S3-compatible XML and its fingerprint `NoSuchBucket` is the <Code> in
        # Amazon's own body. Under match_body, S3's earlier position in the file
        # silently decided that tie; asking per-platform means nothing has to.
        assert body_matches(body, cname_platform), filename


def test_duckdns_is_unknown_on_the_tenant_slot_not_asserted_claimable():
    """Was test_duckdns_open_registration_is_vulnerable, which asserted
    `vulnerable is True` on the strength of a caveat nobody had sourced. The
    duckdns.org site documents that anyone can get A subdomain; it says nothing
    about a released subdomain returning to the pool, and that is the whole
    question. Unknown, so `null` - which stage 4 routes to review."""
    platform = match_cname("abandoned.duckdns.org")
    assert platform is not None
    assert platform["platform"] == "DuckDNS"
    assert platform["claim_tenant_slot"] == "UNKNOWN"


def test_azure_container_apps_labelled_but_not_takeoverable():
    # real census shape: the env hash makes the default FQDN unguessable
    platform = match_cname("bluestone-1842589c.westeurope.azurecontainerapps.io")
    assert platform is not None
    assert platform["platform"] == "Azure Container Apps"
    # Recognised, not a takeover - and now on the field that says why: the
    # environment identifier in the FQDN is not attacker-suppliable.
    assert platform["claim_tenant_slot"] == "NO"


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
        if not auto_confirmable(p)
        and {p["claim_custom_domain"], p["claim_tenant_slot"]} & {"HIGH", "MEDIUM", "LOW"}
    ]
    assert "Cloudflare Pages" in claimable_but_unconfirmable
    assert "Render" in claimable_but_unconfirmable


def test_auto_confirmable_is_derived_from_the_two_fields_that_carry_a_signal():
    """`confirmation` held this as one of four strings and two of those values
    were doing another field's job - `body` restated `body_fingerprint is not
    None` and had drifted from it on 6 entries. Derived, it cannot drift.

    Deliberately NOT part of the grade: `claim_*` says whether someone could
    take the name, this says whether WE can show it. Fly.io is the proof the
    two are independent - HIGH with nothing able to confirm it."""
    for platform in PLATFORMS:
        expected = bool(platform.get("body_fingerprint")
                        or platform.get("target_nxdomain"))
        assert auto_confirmable(platform) is expected, platform["platform"]
    fly = next(p for p in PLATFORMS if p["platform"] == "Fly.io")
    assert fly["claim_tenant_slot"] == "HIGH" and not auto_confirmable(fly)


def test_no_entry_carries_the_deleted_fields():
    """`confirmation` contradicted the graded fields (Google Cloud Storage:
    not_claimable beside a documented claimable slot). `body_confirms_tenant_slot`
    and `slot_scope` were grade modifiers whose effect is now IN the grade.
    A re-added one would be a second, silent opinion."""
    for platform in PLATFORMS:
        for dead in ("confirmation", "body_confirms_tenant_slot", "slot_scope"):
            assert dead not in platform, (platform["platform"], dead)


def test_the_two_slot_patterns_never_appear_on_the_same_entry():
    """They point OPPOSITE ways: slot_generated_pattern forces NO on a graded
    value, tenant_slot_exception_pattern reopens a NO to UNKNOWN. An entry with
    both would have the first silently override the second."""
    for platform in PLATFORMS:
        assert not (platform.get("slot_generated_pattern")
                    and platform.get("tenant_slot_exception_pattern")), platform["platform"]


def test_every_entry_answers_both_mechanisms_and_cites_any_answer_it_gives():
    """The schema-integrity rule that keeps this file honest: a mechanism is
    true, false, or an explicit `null`, and any non-null value names the source
    it came from. `null` is a respectable answer; an uncited `true`/`false` is
    not."""
    for platform in PLATFORMS:
        values = [platform[m] for m in MECHANISMS]
        for mechanism, value in zip(MECHANISMS, values):
            assert value in GRADES, (platform["platform"], mechanism, value)
        if any(v != "UNKNOWN" for v in values):
            evidence = platform.get("claim_evidence")
            assert isinstance(evidence, str) and evidence.strip(), platform["platform"]
        else:
            # Both UNKNOWN, so nothing to cite - but the caveat has to say why,
            # or the entry is silently undecided.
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


# Pages that any host on the internet can serve. None of them says anything
# about a tenant slot, so no platform fingerprint may claim one.
DECOY_PAGES = {
    "stock apache 404": "<html><head><title>404 Not Found</title></head><body>"
                        "<h1>Not Found</h1><p>The requested URL was not found on "
                        "this server.</p></body></html>",
    "nextjs default 404": "<html><body><h1>404</h1>"
                          "<div>404: This page could not be found</div></body></html>",
    "nginx 405": "<html>\n<head><title>405 Not Allowed</title></head>\n"
                 "<body>\n<center><h1>405 Not Allowed</h1></center>\n</body>\n</html>",
    "nginx 502": "<html>\n<head><title>502 Bad Gateway</title></head>\n"
                 "<body>\n<center><h1>502 Bad Gateway</h1></center>\n</body>\n</html>",
    "iis 404": "<html><head><title>404 - File or directory not found.</title></head>"
               "<body><h2>404 - File or directory not found.</h2></body></html>",
    "generic json 404": '{"error":"not found","status":404}',
}


@pytest.mark.parametrize("label", sorted(DECOY_PAGES))
def test_no_fingerprint_claims_a_generic_error_page(label):
    """Two entries shipped a page anyone can serve: Unbounce carried the stock
    Apache 404 (it matched 108 Google Cloud Run pages) and Fury the Next.js
    default (57 live Vercel sites). Both are now null.

    A fingerprint this generic is worse than none. The judge asks about the one
    platform the CNAME named, so a generic entry no longer shadows a correct one
    further down the file - but it still answers YES for a page that proves
    nothing, which turns a name that may be wide open into a confirmed finding,
    and answers NO nowhere useful. Every entry is asked, because any of them
    matching is the defect.
    """
    body = DECOY_PAGES[label]
    matched = [p for p in PLATFORMS if body_matches(body, p)]
    assert not matched, "; ".join(
        f"{p['platform']}'s body_fingerprint {p['body_fingerprint']!r} "
        f"matches a generic {label}" for p in matched)


def test_body_matches_cannot_be_shadowed_by_file_order():
    """The judge asks about ONE platform, so a generic entry elsewhere in the
    file cannot answer for it."""
    vercel = _platform("Vercel")
    pages = _platform("GitHub Pages")
    body = "The deployment could not be found on Vercel"
    assert body_matches(body, vercel) is True
    assert body_matches(body, pages) is False
    # An entry with no fingerprint never matches anything, including "".
    nofp = next(e for e in PLATFORMS if e["body_fingerprint"] is None)
    assert body_matches(body, nofp) is False
    assert body_matches("", nofp) is False
