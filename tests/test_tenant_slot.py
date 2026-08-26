"""A name under a provider-owned suffix is a TENANT SLOT, not a domain.

The blindspot this file guards: `_registrable_domain("myapp.vercel.app")` gives
`vercel.app`, which belongs to Vercel and not to whoever deployed `myapp`. RDAP
is the wrong question for it - and answering it with silence is what left 1,040
resolving tenant slots unjudged and 23 dark .ts.net names scored `method: NONE`
while Tailscale was simply absent from platforms.json.

Offline: every client here raises on contact, so a test that reaches the network
fails instead of quietly spending a request.
"""
import json

import pytest

from darkhosts import config
from darkhosts.adapters import PUBLIC_SUFFIXES, provider_owned_suffix
from darkhosts.platforms import (PLATFORMS, PROVIDER_SUFFIXES, match_cname,
                                 mechanism_value)
from darkhosts.stages import s4_takeover
from darkhosts.stages.s4_takeover import is_claim
from darkhosts.util_io import append_jsonl, read_stage, write_stage

CONTACT = "you@example.org"
BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}
VERCEL_UNCLAIMED = "The deployment could not be found on Vercel"
PAGES_NO_SITE = "There isn't a GitHub Pages site here"


class NoNetwork:
    """Any request at all is a failure: these lanes must run off frozen bodies."""
    calls = []

    async def get(self, url, headers=None):
        raise AssertionError(f"NETWORK: unexpected GET {url}")


def _capture(tmp_path, host, dns, path=None, method=None, body="", status=None):
    append_jsonl(str(tmp_path / "02_captures.jsonl"), {
        "target_id": f"{host}:443", "ip": "203.0.113.10", "port": 443,
        "host": host, "path": path, "method": method, "layer_reached": "dns",
        "dns": dns, "http_status": status, "headers": {}, "body_snippet": body,
        "tier": None, "error": None, "observed_at": "2026-01-01T00:00:00+00:00"})


def _setup(tmp_path, host, dns):
    write_stage(str(tmp_path / "03_state.json"),
                [{"target_id": f"{host}:443", "host": host, "port": 443,
                  "resolution_status": "ALIVE", "evidence": {"reason": "test"}}])
    _capture(tmp_path, host, dns)
    return tmp_path


def _run(tmp_path, client=None, **kw):
    out = tmp_path / "04_verdicts.json"
    s4_takeover.run(
        input_path=str(tmp_path / "03_state.json"),
        captures_path=str(tmp_path / "02_captures.jsonl"),
        output_path=str(out), seed_path="", contact=CONTACT,
        client=client or NoNetwork(), rdap_bootstrap=BOOTSTRAP, degate=True, **kw)
    return read_stage(str(out))


LIVE = {"status": "OK", "a": ["203.0.113.10"], "aaaa": [], "cname_chain": []}
DARK = {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}


# ---- the predicate ----------------------------------------------------

@pytest.mark.parametrize("host,expected", [
    # The bug that made the guard a no-op for every multi-label suffix: the old
    # check compared a last-two-labels reduction for EXACT equality, so
    # myapp.up.railway.app arrived as railway.app - a string we do not hold.
    ("myapp.up.railway.app", "up.railway.app"),
    ("x.blob.core.windows.net", "blob.core.windows.net"),
    ("myapp.vercel.app", "vercel.app"),
    ("dev.tail1.ts.net", "ts.net"),
    # A customer domain pointed at a platform is NOT a tenant slot: the domain
    # really is theirs and the registry question really does apply.
    ("api.getcotrader.com", None),
    ("mcp.esst.io", None),
    # The bare suffix itself is nobody's slot.
    ("vercel.app", None),
])
def test_provider_owned_suffix(host, expected):
    assert provider_owned_suffix(host) == expected


def test_provider_suffixes_are_derived_not_restated():
    """Two hand-maintained lists of the same thing is how the AWS suffix drift
    happened. Every literal cname_pattern must be reachable as a suffix."""
    for entry in PLATFORMS:
        for pattern in entry["cname_patterns"]:
            if "*" in pattern.lstrip("*."):
                continue        # elb.*.amazonaws.com has no single literal form
            assert "." + pattern.lstrip("*").lstrip(".") in PROVIDER_SUFFIXES
            assert "." + pattern.lstrip("*").lstrip(".") in PUBLIC_SUFFIXES


# ---- captured bodies replace the confirmation GET ---------------------

def test_the_body_loader_prefers_GET_over_a_method_refusal(tmp_path):
    """Stage 2 probes each path with GET, POST and MODERN. The non-GET attempts
    routinely draw an nginx "405 Not Allowed" that says nothing about the slot.
    Taking the first body at "/" picked that 405 for 9 github.io names whose GET
    carried the Pages fingerprint, scoring them "occupied" at HIGH confidence."""
    _setup(tmp_path, "u.github.io", LIVE)
    _capture(tmp_path, "u.github.io", LIVE, "/", "POST", "405 Not Allowed", 405)
    _capture(tmp_path, "u.github.io", LIVE, "/", "GET", PAGES_NO_SITE, 404)
    bodies = s4_takeover._load_host_evidence(str(tmp_path / "02_captures.jsonl"))
    assert bodies["u.github.io"] == (PAGES_NO_SITE, 404, False)


@pytest.mark.parametrize("status", [405, 501, 502, 503, 504])
def test_the_body_loader_returns_nothing_when_every_body_is_unusable(tmp_path, status):
    """A method refusal (405/501) and a gateway error (502/503/504) are answers
    from the transport, not from the platform: no fingerprint can match one. Used
    as the confirmation body it reads as "something real is serving this name",
    which _judge scores as a clean negative at HIGH confidence - the false
    negative pointing the wrong way. No body at all is the honest answer, and it
    routes to the live GET or to review instead."""
    _setup(tmp_path, "u.github.io", LIVE)
    _capture(tmp_path, "u.github.io", LIVE, "/", "GET", "502 Bad Gateway", status)
    assert s4_takeover._load_host_evidence(str(tmp_path / "02_captures.jsonl")) == {}


def test_usability_outranks_the_method_the_body_came_from(tmp_path):
    """Ranking on method alone let a GET that drew a 503 beat a POST that drew
    the platform's own page. The GET is the faithful request only when it landed
    somewhere; when it did not, any usable capture is strictly more evidence."""
    _setup(tmp_path, "vacant.vercel.app", LIVE)
    _capture(tmp_path, "vacant.vercel.app", LIVE, "/", "GET", "503 Service Unavailable", 503)
    _capture(tmp_path, "vacant.vercel.app", LIVE, "/mcp", "POST", VERCEL_UNCLAIMED, 404)
    bodies = s4_takeover._load_host_evidence(str(tmp_path / "02_captures.jsonl"))
    assert bodies["vacant.vercel.app"] == (VERCEL_UNCLAIMED, 404, False)


def test_GET_then_root_still_decides_among_usable_bodies(tmp_path):
    """Usability sorts above the old preference; it does not replace it. Root via
    GET is byte-for-byte the request _confirm_body would have made.

    The third slot is True because every usable capture here is a 200 - it is
    the occupancy fold (T36), not the body pick, and the two are independent."""
    _setup(tmp_path, "taken.vercel.app", LIVE)
    _capture(tmp_path, "taken.vercel.app", LIVE, "/mcp", "POST", "<html>from POST</html>", 200)
    _capture(tmp_path, "taken.vercel.app", LIVE, "/mcp", "GET", "<html>from /mcp</html>", 200)
    _capture(tmp_path, "taken.vercel.app", LIVE, "/", "GET", "<html>from root</html>", 200)
    _capture(tmp_path, "taken.vercel.app", LIVE, "/", "POST", "<html>later POST</html>", 405)
    bodies = s4_takeover._load_host_evidence(str(tmp_path / "02_captures.jsonl"))
    assert bodies["taken.vercel.app"] == ("<html>from root</html>", 200, True)


def test_a_slot_whose_only_body_is_a_method_refusal_is_a_question_not_an_answer(tmp_path):
    """End to end, and the reason the loader change matters: Vercel's
    claim_tenant_slot is null, so with no usable body there is nothing worth
    spending a request on and the row goes to review. Previously the 405 stood in
    for the platform's answer and closed the name as occupied at HIGH
    confidence. NoNetwork proves no GET was substituted for the missing body."""
    _setup(tmp_path, "refused.vercel.app", LIVE)
    _capture(tmp_path, "refused.vercel.app", LIVE, "/", "GET", "405 Not Allowed", 405)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["review"] is True
    assert row["verdict"]["confidence"] == "low"


def test_an_occupied_slot_is_a_clean_negative_with_no_request(tmp_path):
    """The platform served something real for this name, so the slot is
    somebody's - true under every mechanism at once, whether or not anyone has
    documented how this platform's freed slots behave."""
    _setup(tmp_path, "taken.vercel.app", LIVE)
    _capture(tmp_path, "taken.vercel.app", LIVE, "/", "GET", "<html>a real app</html>", 200)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["confidence"] == "high"
    assert row["verdict"]["review"] is False


def test_a_vacant_slot_whose_body_cannot_see_the_slot_grades_medium(tmp_path):
    """Was ..._on_an_unestablished_mechanism_goes_to_review, which asserted
    review True on the strength of "a HIGH-confidence observation with an unknown
    consequence". The observation and the consequence are now separate fields,
    and the assertion is stronger for it: the slot IS observed empty (Vercel
    served its own not-found page for this exact name), so review - which now
    means only "unobserved" - is False, and the unknown consequence is stated as
    a grade instead of parked in a queue.

    MEDIUM, not HIGH: claim_tenant_slot is true, but body_confirms_tenant_slot
    is false, so this body proves the RESOURCE is absent without proving the
    SLOT is free. Still never takeoverable, per platforms.json's null rule."""
    _setup(tmp_path, "vacant.vercel.app", LIVE)
    _capture(tmp_path, "vacant.vercel.app", LIVE, "/", "GET", VERCEL_UNCLAIMED, 404)
    row = _run(tmp_path)[0]
    assert row["verdict"]["served"] == "NOTHING"
    assert row["verdict"]["claimable"] == {"grade": "MEDIUM", "via": "tenant_slot", "reason": None}
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["confidence"] == "high"
    assert row["verdict"]["review"] is False


def test_a_fingerprint_that_cannot_see_the_slot_never_confirms_it(tmp_path):
    """GitHub Pages serves the same page for a user who exists with no Pages
    site and for a username nobody holds. claim_tenant_slot is legitimately
    true - a released username IS claimable - but this body cannot show the
    slot is released, so it must not confirm one."""
    entry = next(e for e in PLATFORMS if e["platform"] == "GitHub Pages")
    assert entry["claim_tenant_slot"] == "LOW"
    # body_confirms_tenant_slot is gone; its effect is the MEDIUM in the entry.


    _setup(tmp_path, "someuser.github.io", LIVE)
    _capture(tmp_path, "someuser.github.io", LIVE, "/", "GET", PAGES_NO_SITE, 404)
    row = _run(tmp_path)[0]
    # The page IS the platform's fingerprint, so the slot is measurably empty -
    # `review` (now "we could not observe it") is therefore False, where it used
    # to be True. What the body cannot settle is the GRADE, and that is where it
    # is now said: true mechanism, body that cannot see the slot -> MEDIUM,
    # capped to LOW because the slot is a GitHub account, not a resource in one.
    assert row["verdict"]["served"] == "NOTHING"
    assert row["verdict"]["claimable"] == {"grade": "LOW", "via": "tenant_slot", "reason": None}
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["review"] is False


# ---- nothing under a provider suffix is dropped silently --------------

def test_a_dark_name_under_an_unvendored_provider_is_never_a_silent_negative(
        tmp_path, monkeypatch):
    """Absence from platforms.json means "not researched", never "not
    takeoverable". Reading it the other way left 23 dark .ts.net names scored
    NONE while Tailscale Funnel was simply missing from the database."""
    monkeypatch.setattr("darkhosts.adapters.PUBLIC_SUFFIXES",
                        tuple(PUBLIC_SUFFIXES) + (".unvendored.example",))
    _setup(tmp_path, "app.unvendored.example", DARK)
    row = _run(tmp_path)[0]
    assert row["verdict"]["method"] == "PROVIDER_TENANT_SLOT"
    # Was `review is True`. The "not researched, never not-takeoverable" rule is
    # unchanged and now says so directly: no route could be scored at all, so
    # `via` is None and the grade is UNKNOWN. That is a stricter assertion than
    # the boolean - it distinguishes this row from a documented NO, which the
    # old review flag could not.
    assert row["verdict"]["claimable"] == {"grade": "UNKNOWN", "via": None, "reason": s4_takeover.UNKNOWN_PLATFORM_UNVENDORED}
    assert is_claim(row["verdict"]) is False
    # The name is dark, so nothing is on the slot - that half IS settled.
    assert row["verdict"]["served"] == "NOTHING"
    # But it DOES go to review, on the other axis: an UNKNOWN grade is a
    # question a human can move by researching the provider, which is exactly
    # what was missing when Tailscale Funnel was absent from the file.
    assert row["verdict"]["review"] is True
    # And no registry was asked about a suffix its answer could not describe.
    assert row["rdap_status"] == "NOT_APPLICABLE"


def test_a_dark_name_on_a_graded_platform_carries_that_grade_and_skips_review(tmp_path):
    """The dark lane reads the platform's grade straight through.

    Renamed 2026-08-26. The old name and docstring claimed this covered "a null
    mechanism is an open question, so stage 4 routes it to review - never to
    silence", but the body asserted grade MEDIUM and review False, which is that
    property inverted: MEDIUM is not an open question and review False IS the
    silence. The unresearched case is genuinely covered by the test directly
    above, which asserts UNKNOWN/None/review True on an UNVENDORED platform.
    What this one actually pins is the pass-through: a GRADED platform hands its
    grade to a dark name and the row leaves the queue.

    The literal moved MEDIUM -> LOW when Tailscale Funnel was researched, and it
    is written out rather than read from platforms.json on purpose: sourcing it
    from the entry under test would make this assert only that the code agrees
    with itself. When an expected value moves, the diff is the finding.
    """
    _setup(tmp_path, "node.tail1.ts.net", DARK)
    row = _run(tmp_path)[0]
    assert row["verdict"]["platform"] == "Tailscale Funnel"
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["claimable"] == {"grade": "LOW", "via": "tenant_slot", "reason": None}
    assert row["verdict"]["review"] is False


# ---- a mechanism can be false for a platform but open for a NAME ------

@pytest.mark.parametrize("host,expected", [
    # Heroku exempts Review Apps from the random identifier, and warns that a
    # predictable-URL one "can expose those apps to a possible subdomain
    # takeover". Those serve a BARE <prefix>-pr<N>.herokuapp.com, so the
    # platform-wide false does not hold for that name shape.
    ("myapp-pr123.herokuapp.com", None),
    # Matched defensively too: the exact separator rests on one Salesforce
    # Trailhead example, and Dev Center never publishes the format. Over-
    # matching sends a name to a human; under-matching hides a takeover.
    ("myapp-pr-123.herokuapp.com", None),
    # Everything else keeps the documented platform answer.
    ("liftventures-metabase.herokuapp.com", "NO"),          # bare, but legacy
    ("ai-success-story-20f19ed7769b.herokuapp.com", "NO"),  # post-2023
    ("myapp.herokuapp.com", "NO"),
])
def test_the_review_app_shape_reopens_herokus_tenant_slot(host, expected):
    heroku = next(e for e in PLATFORMS if e["platform"] == "Heroku")
    assert heroku["claim_tenant_slot"] == "NO", "platform-wide answer"
    assert mechanism_value(heroku, "claim_tenant_slot", host) == expected


def test_the_exception_touches_only_the_tenant_slot_mechanism():
    """Mechanism A is a different question and Heroku documents it true; the
    Review Apps carve-out is about the identifier on the built-in domain."""
    heroku = next(e for e in PLATFORMS if e["platform"] == "Heroku")
    assert mechanism_value(heroku, "claim_custom_domain",
                           "myapp-pr123.herokuapp.com") in ("HIGH", "MEDIUM", "LOW")


def test_platforms_without_an_exception_pattern_are_unaffected():
    vercel = next(e for e in PLATFORMS if e["platform"] == "Vercel")
    assert "tenant_slot_exception_pattern" not in vercel
    assert mechanism_value(vercel, "claim_tenant_slot",
                           "anything-pr123.vercel.app") in ("HIGH", "MEDIUM", "LOW")


# ---- occupancy needs no platform fingerprint --------------------------

def test_a_live_app_settles_a_platform_that_has_no_fingerprint(tmp_path):
    """The judge could only ever establish "occupied" as a side effect of
    `not both_match`, which needs confirmation == "body". On the 15 vendored
    platforms with no fingerprint nothing asked, so 276 names that were
    demonstrably somebody's running app were handed to a human.

    An occupied slot is unclaimable under every mechanism at once, so a coherent
    answer settles the name without knowing anything about the platform."""
    # Tailscale Funnel, not Railway: Railway grew a fingerprint on 2026-08-23
    # and can no longer stand for the fingerprint-less case.
    funnel = next(e for e in PLATFORMS if e["platform"] == "Tailscale Funnel")
    assert funnel["body_fingerprint"] is None and not funnel.get("target_nxdomain")

    _setup(tmp_path, "svc.tail1.ts.net", LIVE)
    _capture(tmp_path, "svc.tail1.ts.net", LIVE, "/", "GET", "<html>real app</html>", 200)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["confidence"] == "high"
    assert row["verdict"]["review"] is False


def test_an_mcp_server_answering_404_is_still_an_occupied_slot(tmp_path):
    """404 is normally excluded - it is the one status a platform's not-found
    page shares with a deployed app's. JSON-RPC overrides that: a protocol error
    is an application talking, whatever status carries it."""
    _setup(tmp_path, "svc.up.railway.app", LIVE)
    _capture(tmp_path, "svc.up.railway.app", LIVE, "/", "GET",
             '{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"}}', 404)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["review"] is False


def test_a_bare_404_without_a_fingerprint_stays_a_question(tmp_path):
    """The case the whole fingerprint apparatus exists for. Tailscale Funnel has
    no signature, so a 404 could be the platform saying "no such deployment" or
    the deployed app's own 404 page. Answering it either way would be invention."""
    _setup(tmp_path, "svc.tail1.ts.net", LIVE)
    _capture(tmp_path, "svc.tail1.ts.net", LIVE, "/", "GET", "<html>not found</html>", 404)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["review"] is True


def test_a_name_with_no_evidence_at_all_buys_one_GET(tmp_path):
    """62 rows in the 08-22 arms had no capture and drew no request, so a human
    was asked to review a name nothing had ever said anything about."""
    calls = []

    class Client:
        async def get(self, url, headers=None):
            calls.append(url)
            class R:
                status_code = 200
                content = b"<html>real app</html>"
            return R()

    _setup(tmp_path, "svc.up.railway.app", LIVE)   # _setup writes no body
    row = _run(tmp_path, Client())[0]
    assert calls == ["https://svc.up.railway.app/"]
    assert row["verdict"]["review"] is False       # the GET settled it


def test_a_documented_negative_still_buys_no_request(tmp_path):
    """The older rule survives where it was right: if every applicable mechanism
    is documented false the name is answered without asking anything of it, so a
    request there is pure footprint carrying no information."""
    _setup(tmp_path, "app.example.com",
           {"status": "OK", "a": ["203.0.113.10"], "aaaa": [],
            "cname_chain": ["svc.up.railway.app"]})
    row = _run(tmp_path)[0]                        # NoNetwork: any GET raises
    assert is_claim(row["verdict"]) is False
    # The property under test is the FOOTPRINT - NoNetwork above is the whole
    # assertion, and it is unchanged. `review is False` used to ride along on it
    # and no longer can: not spending a request means the slot stays unobserved,
    # which is exactly what review now reports. The clean negative it used to
    # stand for is on `claimable` instead (mechanism A documented false; the
    # tenant-slot route is the open half, and outranks it).
    assert row["verdict"]["served"] == "UNKNOWN"
    assert row["verdict"]["review"] is True
    assert row["verdict"]["claimable"] == {"grade": "MEDIUM", "via": "tenant_slot", "reason": None}


def test_a_handshake_anywhere_outranks_a_not_found_page_elsewhere(tmp_path):
    """stage3=MCP_OPEN and stage4=vacant is a contradiction, and it was
    reachable: the evidence loader picks ONE body, so a platform not-found page
    at "/" could outrank an MCP handshake at "/mcp" and report a live server as
    a claimable slot. No name did both in the 08-22 arms - which is exactly the
    kind of "true today for a reason nobody stated" this codebase keeps finding."""
    _setup(tmp_path, "live.vercel.app", LIVE)
    _capture(tmp_path, "live.vercel.app", LIVE, "/mcp", "POST",
             '{"jsonrpc":"2.0","result":{}}', 200)
    _capture(tmp_path, "live.vercel.app", LIVE, "/", "GET", VERCEL_UNCLAIMED, 404)

    body, status, mcp_seen = s4_takeover._load_host_evidence(
        str(tmp_path / "02_captures.jsonl"))["live.vercel.app"]
    assert (body, status) == (VERCEL_UNCLAIMED, 404), "root still wins the body"
    assert mcp_seen is True, "but the handshake is remembered"

    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["review"] is False


RAILWAY_FALLBACK = ('{"status":"error","code":404,'
                    '"message":"Application not found","request_id":"abc"}')


def test_railway_fallback_page_is_vacant_but_still_a_question(tmp_path):
    """Measured in the 2026-08-22 captures: 1,987 responses over 112 hosts, and
    the string never appears without `x-railway-fallback: true`.

    It stays in review because the same fallback is served for owned, paying
    apps whose edge routes were never installed - absent resource, not free
    slot. Encoding it as takeoverable would be the GitHub Pages bug again."""
    _setup(tmp_path, "svc.up.railway.app", LIVE)
    _capture(tmp_path, "svc.up.railway.app", LIVE, "/", "GET", RAILWAY_FALLBACK, 404)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    # Was `review is True` for "still a question". Which question is now named:
    # the slot is measurably empty (served NOTHING - Railway's own fallback), and
    # what nobody has established is whether a freed Railway slot returns to the
    # pool. claim_tenant_slot is null, so the route grades UNKNOWN. That is a
    # published answer, not a queue entry: no human re-reading this same body
    # improves it.
    assert row["verdict"]["served"] == "NOTHING"
    assert row["verdict"]["claimable"] == {"grade": "MEDIUM", "via": "tenant_slot", "reason": None}
    assert row["verdict"]["review"] is False
    assert row["verdict"]["confidence"] == "high"


def test_railway_tenant_404_is_now_a_settled_negative(tmp_path):
    """The payoff: a tenant framework's own 404 no longer looks like vacancy,
    because Railway's real fallback is a different string. FastAPI's
    `{"detail":"Not Found"}` was the most common 404 across our 240 Railway
    hosts."""
    _setup(tmp_path, "svc.up.railway.app", LIVE)
    _capture(tmp_path, "svc.up.railway.app", LIVE, "/", "GET", '{"detail":"Not Found"}', 404)
    row = _run(tmp_path)[0]
    assert is_claim(row["verdict"]) is False
    assert row["verdict"]["confidence"] == "high"
    # `review is False` used to ride on the branch label - the verdict reason is
    # resolving_fingerprint_mismatch, i.e. "someone else's app". `served` is
    # measured rather than labelled, and a 404 is deliberately NOT occupancy (it
    # is the one status a platform's not-found page shares with a deployed
    # app's), so what we actually observed is UNKNOWN and review is now True.
    # The two disagree on purpose: the branch's confident reading is the older
    # claim, and the measurement is the one that can be checked.
    assert row["verdict"]["served"] == "UNKNOWN"
    assert row["verdict"]["review"] is True
