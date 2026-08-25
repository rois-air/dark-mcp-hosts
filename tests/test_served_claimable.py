"""`served` and `claimable`: what is on the slot, and who else could have it.

One boolean used to answer both. That made "the slot is empty but nobody has
established whether this platform's freed slots return to the pool" and "we
could not observe anything" the same row (`review: True`), when only the second
is a question a human can move - and it made `takeoverable` a value nine return
sites each decided for themselves.

This file pins the split: the three claim routes and their independent grades,
the max-of-routes rule, the two qualifiers that can close or cap mechanism B,
and the two derived views (`takeoverable`, `review`) that must never be
assigned anywhere else.

Offline: every client raises on contact, and the pure-function tests touch no
I/O at all.
"""
import inspect
import os
import re

import pytest

from darkhosts.platforms import PLATFORMS, auto_confirmable, mechanism_value
from darkhosts.stages import s4_takeover
from darkhosts.stages.s4_takeover import is_claim
from darkhosts.util_io import append_jsonl, read_stage, write_stage

CONTACT = "you@example.org"
BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}

PAGES_NO_SITE = "There isn't a GitHub Pages site here"

# TEST-NET-3 and .example everywhere: no fixture in this repo may carry a real
# host identifier.
LIVE = {"status": "OK", "a": ["203.0.113.30"], "aaaa": [], "cname_chain": []}
DARK = {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}


def _dark_via(target):
    return {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": [target]}


class NoNetwork:
    async def get(self, url, headers=None):
        raise AssertionError(f"NETWORK: unexpected GET {url}")


class _Resp:
    def __init__(self, status_code, content=b""):
        self.status_code, self.content = status_code, content

    def json(self):
        import json as _json
        return _json.loads(self.content)


class RegistryOnly:
    """Answers the one RDAP question and refuses every body GET.

    A dark name that is NOT under a provider suffix always scores the rdap
    route, and an unanswerable registry grades UNKNOWN - which outranks NO and
    would stand in for the platform route these tests are about. Answering
    REGISTERED puts the registry at a clean NO so the platform routes are what
    the assertion actually sees.
    """

    def __init__(self, status=200):
        self._status = status
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        if url.startswith("https://rdap.example-registry.com/domain/"):
            return _Resp(self._status, b"{}" if self._status == 200 else b"")
        raise AssertionError(f"NETWORK: unexpected GET {url}")


def _capture(tmp_path, host, dns, path=None, method=None, body="", status=None):
    append_jsonl(str(tmp_path / "02_captures.jsonl"), {
        "target_id": f"{host}:443", "ip": "203.0.113.30", "port": 443,
        "host": host, "path": path, "method": method, "layer_reached": "dns",
        "dns": dns, "http_status": status, "headers": {}, "body_snippet": body,
        "tier": None, "error": None, "observed_at": "2026-01-01T00:00:00+00:00"})


def _judge_one(tmp_path, host, dns, body=None, status=None, resolution="ALIVE",
               client=None):
    """One name through the real stage-4 run, with no body GET on the wire."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    write_stage(str(tmp_path / "03_state.json"),
                [{"target_id": f"{host}:443", "host": host, "port": 443,
                  "resolution_status": resolution, "evidence": {"reason": "test"}}])
    _capture(tmp_path, host, dns)
    if body is not None:
        _capture(tmp_path, host, dns, "/", "GET", body, status)
    out = tmp_path / "04_verdicts.json"
    s4_takeover.run(
        input_path=str(tmp_path / "03_state.json"),
        captures_path=str(tmp_path / "02_captures.jsonl"),
        output_path=str(out), seed_path="", contact=CONTACT,
        client=client if client is not None else RegistryOnly(),
        rdap_bootstrap=BOOTSTRAP, degate=True)
    return read_stage(str(out))[0]["verdict"]


def _entry(name):
    return next(e for e in PLATFORMS if e["platform"] == name)


def _mech_for(platform, host):
    return lambda field: mechanism_value(platform, field, host)


# ---- route 1: rdap ----------------------------------------------------

@pytest.mark.parametrize("status,expected", [
    ("UNREGISTERED", "HIGH"),      # nobody holds it: buy it outright
    ("REGISTERED", "NO"),
    ("INCONCLUSIVE", "UNKNOWN"),
    ("NOT_APPLICABLE", None),      # a tenant slot / a resolving name
    ("NOT_ASKED", None),           # an IP literal: no registrable domain
])
def test_the_rdap_route_grades_a_registrable_domain(status, expected):
    assert s4_takeover._rdap_route(status)[0] == expected


def test_an_unregistered_dark_domain_is_high_via_rdap(tmp_path):
    """The one route that needs no platform at all. NXDOMAIN plus a registry 404
    is an empty slot on a domain anybody can buy - which is exactly the pair
    `takeoverable` is now defined as."""
    v = _judge_one(tmp_path, "ghost.example.com", DARK, resolution="NO_DNS",
                   client=RegistryOnly(404))
    assert v["claimable"] == {"grade": "HIGH", "via": "rdap", "reason": None}
    assert v["served"] == "NOTHING"      # NO_DNS: nothing is deployed on it
    assert is_claim(v) is True
    assert v["review"] is False


def test_a_registered_dark_domain_is_a_clean_no_via_rdap(tmp_path):
    v = _judge_one(tmp_path, "ghost.example.com", DARK, resolution="NO_DNS")
    assert v["claimable"] == {"grade": "NO", "via": "rdap", "reason": None}
    assert is_claim(v) is False


# ---- route 2: custom_domain (mechanism A) -----------------------------

@pytest.mark.parametrize("value,expected", [
    ("HIGH", "HIGH"), ("MEDIUM", "MEDIUM"), ("LOW", "LOW"), ("NO", "NO"),
    ("UNKNOWN", "UNKNOWN"),
    # mechanism_value's Heroku carve-out still hands back a bare None, and the
    # null contract holds: absence of an answer is never a negative.
    (None, "UNKNOWN"),
])
def test_the_custom_domain_route_reads_the_grade(value, expected):
    assert s4_takeover._custom_domain_route(lambda _f: value)[0] == expected


def test_a_dangling_custom_domain_on_heroku_is_high_via_custom_domain(tmp_path):
    """Heroku: claim_custom_domain true, claim_tenant_slot false. Both routes
    apply (the name arrived by CNAME), they disagree, and the HIGH one wins and
    says which one it was."""
    heroku = _entry("Heroku")
    assert (heroku["claim_custom_domain"], heroku["claim_tenant_slot"]) == ("HIGH", "NO")

    v = _judge_one(tmp_path, "mcp.example.com", _dark_via("scrubbed-app.herokuapp.com"),
                   resolution="DANGLING_CNAME")
    assert v["claimable"] == {"grade": "HIGH", "via": "custom_domain", "reason": None}


# ---- route 3: tenant_slot (mechanism B) -------------------------------

def _slot(**over):
    """A synthetic platform entry - only the fields the route reads."""
    entry = {"platform": "Synthetic", "claim_tenant_slot": "HIGH",
             "claim_custom_domain": "NO"}
    entry.update(over)
    return entry


@pytest.mark.parametrize("entry,expected", [
    (_slot(claim_tenant_slot="NO"), "NO"),
    (_slot(claim_tenant_slot="UNKNOWN"), "UNKNOWN"),
    (_slot(claim_tenant_slot="HIGH"), "HIGH"),
    # MEDIUM and LOW used to be COMPUTED here, from body_confirms_tenant_slot
    # and slot_scope. The entry states them now, so the route reads them like
    # any other grade and there is one fewer place the answer can differ.
    (_slot(claim_tenant_slot="MEDIUM"), "MEDIUM"),
    (_slot(claim_tenant_slot="LOW"), "LOW"),
])
def test_the_tenant_slot_route_reads_the_grade(entry, expected):
    got = s4_takeover._tenant_slot_route(entry, _mech_for(entry, "x.example"),
                                         "x.example")[0]
    assert got == expected


def test_the_generated_slot_pattern_beats_a_true_mechanism():
    """Rule 1, and the point of the whole qualifier: it CLOSES a route that rule
    4 would otherwise open. Checked first, so a platform whose slots are
    genuinely reclaimable still answers NO for the name shapes it generates."""
    entry = _slot(claim_tenant_slot="HIGH",
                  slot_generated_pattern=r"-[a-z0-9]{16}\.[a-z0-9]+-\d{2}\.example$")
    assert s4_takeover._tenant_slot_route(
        entry, _mech_for(entry, "a"), "app-abcdefgh12345678.westus-01.example")[0] == "NO"
    # ...and leaves everything else exactly where rule 4 put it.
    assert s4_takeover._tenant_slot_route(entry, _mech_for(entry, "a"),
                                          "app.example")[0] == "HIGH"


def test_the_generated_slot_pattern_is_not_the_exception_pattern():
    """`tenant_slot_exception_pattern` points the OTHER way: it only fires on a
    value that is already false, and only ever reopens it to null. Two fields
    that both match a host shape against a tenant slot are easy to confuse, so
    pin that they are separate and that neither entry carries the other's."""
    heroku = _entry("Heroku")
    assert "tenant_slot_exception_pattern" in heroku
    assert "slot_generated_pattern" not in heroku
    azure = _entry("Azure App Service")
    assert "slot_generated_pattern" in azure
    assert "tenant_slot_exception_pattern" not in azure
    # The exception reopens a NO to an unknown; it never closes a HIGH.
    assert mechanism_value(heroku, "claim_tenant_slot",
                           "myapp-pr123.herokuapp.com") is None
    assert s4_takeover._tenant_slot_route(
        heroku, _mech_for(heroku, "myapp-pr123.herokuapp.com"),
        "myapp-pr123.herokuapp.com")[0] == "UNKNOWN"


# ---- the account-scoped grades, now stated rather than computed -------

def test_github_pages_is_low_because_the_slot_is_the_account():
    """The grade used to be COMPUTED: claim_tenant_slot true, then capped to LOW
    by slot_scope: "account". Both inputs are gone and the entry says LOW.

    The reasoning did not disappear, it moved to the caveat: a released GitHub
    username IS claimable, but the slot IS the username, so claiming it means
    registering an ACCOUNT - a different and much weaker claim than taking a
    resource slot inside somebody else's account.
    """
    pages = _entry("GitHub Pages")
    assert pages["claim_tenant_slot"] == "LOW"
    assert s4_takeover._tenant_slot_route(
        pages, _mech_for(pages, "u.github.io"), "u.github.io")[0] == "LOW"


@pytest.mark.parametrize("platform", ["Cloudflare Workers", "Modal", "Zendesk"])
def test_the_account_scoped_negatives_are_not_negatives(platform):
    """These three read `claim_tenant_slot: false`, which says "somebody
    established that a freed slot never returns". Nobody did: the whole name is
    user-chosen and is only unavailable while the account holds it.

    Cloudflare Workers is now MEDIUM on researched evidence - the namespace is
    globally shared and first-come, with a live availability oracle - while the
    other two stay open questions. None of the three is a documented negative.
    """
    entry = _entry(platform)
    assert entry["claim_tenant_slot"] in ("MEDIUM", "UNKNOWN"), entry["claim_tenant_slot"]
    assert "2026-08-25" in entry["caveat"]


# ---- the routes are scored independently, and the highest wins --------

def test_a_no_on_one_route_never_silences_a_high_on_another(tmp_path):
    """Azure App Service: claim_custom_domain FALSE (the hostname must point at
    the claimant's own app, or carry that app's asuid TXT), claim_tenant_slot
    TRUE (a deleted app's FQDN returns to the global pool). A single-mechanism
    read let whichever route the arrival shape named stand for both."""
    azure = _entry("Azure App Service")
    assert (azure["claim_custom_domain"], azure["claim_tenant_slot"]) == ("NO", "HIGH")

    v = _judge_one(tmp_path, "mcp.example.com",
                   _dark_via("plainapp.azurewebsites.net"),
                   resolution="DANGLING_CNAME")
    assert v["claimable"] == {"grade": "HIGH", "via": "tenant_slot", "reason": None}


def test_and_the_same_in_the_other_direction(tmp_path):
    """The mirror image on Heroku - HIGH on custom_domain, NO on tenant_slot -
    so neither route is privileged by position."""
    v = _judge_one(tmp_path, "mcp.example.com", _dark_via("scrubbed-app.herokuapp.com"),
                   resolution="DANGLING_CNAME")
    assert v["claimable"] == {"grade": "HIGH", "via": "custom_domain", "reason": None}


def test_unknown_outranks_no_so_a_shut_door_cannot_close_an_open_one(tmp_path):
    """Replit: claim_custom_domain false (an A record plus a replit-verify TXT
    that must stay for the domain's whole life), claim_tenant_slot null (nobody
    has established what happens to a deleted deployment's name). Ranking NO
    above UNKNOWN would answer the open question with the closed one's answer.

    Was Railway until 2026-08-25, when its claim_tenant_slot became true by
    operator decision and it stopped being an example of this shape at all.
    """
    replit = _entry("Replit")
    assert (replit["claim_custom_domain"], replit["claim_tenant_slot"]) == ("NO", "UNKNOWN")

    v = _judge_one(tmp_path, "mcp.example.com", _dark_via("svc.replit.app"),
                   resolution="DANGLING_CNAME")
    assert v["claimable"] == {"grade": "UNKNOWN", "via": "tenant_slot", "reason": s4_takeover.UNKNOWN_PLATFORM_UNRESEARCHED}


@pytest.mark.parametrize("routes,expected", [
    # the ordering, stated once as data
    ([("rdap", "NO"), ("tenant_slot", "UNKNOWN")], ("UNKNOWN", "tenant_slot")),
    ([("rdap", "UNKNOWN"), ("tenant_slot", "LOW")], ("LOW", "tenant_slot")),
    ([("custom_domain", "LOW"), ("tenant_slot", "MEDIUM")], ("MEDIUM", "tenant_slot")),
    ([("custom_domain", "MEDIUM"), ("tenant_slot", "HIGH")], ("HIGH", "tenant_slot")),
    # ties prefer rdap, then custom_domain, then tenant_slot
    ([("custom_domain", "HIGH"), ("tenant_slot", "HIGH")], ("HIGH", "custom_domain")),
    ([("rdap", "HIGH"), ("custom_domain", "HIGH")], ("HIGH", "rdap")),
    ([("custom_domain", "NO"), ("tenant_slot", "NO")], ("NO", "custom_domain")),
])
def test_the_grade_ladder_and_its_tie_break(routes, expected):
    grades = {g for _, g in routes}
    assert grades <= set(s4_takeover._GRADE_RANK), grades
    got = max(routes, key=lambda r: (s4_takeover._GRADE_RANK[r[1]],
                                     -s4_takeover._VIA_RANK[r[0]]))
    assert (got[1], got[0]) == expected


def test_a_name_with_no_scorable_route_is_unknown_not_negative(tmp_path):
    """Absence of a route is absence of research, never a clean negative. That
    reading is what scored 23 dark .ts.net names as `method: NONE` while
    Tailscale Funnel was simply missing from platforms.json."""
    assert s4_takeover._claimable("NOT_APPLICABLE", [], None, lambda _f: None,
                                  "x.example") == {"grade": "UNKNOWN", "via": None, "reason": s4_takeover.UNKNOWN_PLATFORM_UNVENDORED}


# ---- Azure: the generated hostname shape, on the real entry ------------

# Shape-identical scrubbed stand-ins for the two forms measured in the arms
# (9 generated, 11 plain across 20 azurewebsites.net names). No fixture in this
# repo carries a real host identifier, so the app labels are invented and only
# the SHAPE - a 16-character generated component, then a <region>-<NN> label -
# is real. The three names the qualifier was settled against were checked
# against the frozen captures at the time, not vendored here.
AZURE_GENERATED = "scrubbed-api-dncnephzd9eqhsa6.centralus-01.azurewebsites.net"
AZURE_GENERATED_2 = "scrubbedapi-exfjdhghdxc9bbe0.westeurope-01.azurewebsites.net"
AZURE_PLAIN = "scrubbed-qulab-mcp.azurewebsites.net"


def test_the_azure_hash_shape_closes_the_route_and_the_plain_shape_does_not():
    """Microsoft's secure unique default hostname. The <app>-<hash>.<region>-<NN>
    form embeds 16 characters nobody can request, so the slot cannot be
    re-registered even though Azure's freed FQDNs do return to the global pool.
    The legacy <app>.azurewebsites.net form has no such component."""
    azure = _entry("Azure App Service")
    grade = lambda name: s4_takeover._tenant_slot_route(
        azure, _mech_for(azure, name), name)[0]
    assert grade(AZURE_GENERATED) == "NO"
    # ...and the near-misses: a hash with no regional label, and a regional
    # label with no hash, are both the LEGACY shape.
    assert grade("scrubbed-proded4fa3ab.azurewebsites.net") == "HIGH"
    assert grade("scrubbed-api.centralus-01.azurewebsites.net") == "HIGH"
    assert grade(AZURE_GENERATED_2) == "NO"
    assert grade(AZURE_PLAIN) == "HIGH"


def test_the_pattern_is_matched_against_the_slot_not_the_custom_domain(tmp_path):
    """A custom domain CNAMEd at a generated Azure hostname carries none of the
    Azure shape itself - the slot does. Matching `host` instead of the final
    CNAME target would leave the route wide open for exactly the names the
    qualifier exists to close."""
    v = _judge_one(tmp_path, "api.example.com", _dark_via(AZURE_GENERATED),
                   resolution="DANGLING_CNAME")
    # Mechanism A is a documented false on Azure and mechanism B is now shut, so
    # every route that applies says no.
    assert v["claimable"]["grade"] == "NO"
    assert is_claim(v) is False

    plain = _judge_one(tmp_path / "b", "api.example.com", _dark_via(AZURE_PLAIN),
                       resolution="DANGLING_CNAME")
    assert plain["claimable"] == {"grade": "HIGH", "via": "tenant_slot", "reason": None}
    assert is_claim(plain) is True


# ---- served ------------------------------------------------------------

@pytest.mark.parametrize("dark_reason", ["NO_DNS", "DEAD_A_RECORD", "DANGLING_CNAME"])
def test_a_dark_name_serves_nothing_by_dns_alone(dark_reason):
    assert s4_takeover._served(dark_reason, False, None, None, False) == "NOTHING"
    # ...and no body, however occupied-looking, changes that: the name does not
    # resolve, so nothing reached it.
    assert s4_takeover._served(dark_reason, True, "<html>app</html>", 200, True) == "NOTHING"


@pytest.mark.parametrize("occupied,body,status,both,expected", [
    (True, None, None, False, "APP"),            # some other capture settled it
    (False, "<html>app</html>", 200, False, "APP"),
    (False, PAGES_NO_SITE, 404, True, "NOTHING"),   # the platform's own page
    (False, "<html>?</html>", 404, False, "UNKNOWN"),  # 404 is not occupancy
    (False, None, None, False, "UNKNOWN"),       # nothing observed at all
    # APP is settled BEFORE the fingerprint, not beside it. Nothing in the data
    # reaches this - every platform fallback we hold is a 404, and _is_occupied
    # refuses 404 - so the order is pinned rather than left to that coincidence.
    (True, PAGES_NO_SITE, 404, True, "APP"),
])
def test_a_resolving_name_is_measured_occupancy_first(occupied, body, status,
                                                      both, expected):
    assert s4_takeover._served(None, occupied, body, status, both) == expected


# ---- the two derived views --------------------------------------------

@pytest.mark.parametrize("served", ["NOTHING", "APP", "UNKNOWN"])
@pytest.mark.parametrize("grade", ["HIGH", "MEDIUM", "LOW", "NO", "UNKNOWN"])
def test_a_claim_is_an_empty_slot_somebody_can_definitely_claim(served, grade):
    """`is_claim` is the old `takeoverable`, as a view rather than a field."""
    v = {"served": served, "claimable": {"grade": grade, "via": "rdap"}}
    assert is_claim(v) is (served == "NOTHING" and grade == "HIGH")


def test_takeoverable_is_gone_from_the_row_entirely():
    """Not derived-and-emitted - ABSENT. A stored copy of a derivable fact is
    what let the two questions merge into one word in the first place, so the
    row carries the evidence and consumers ask `is_claim` for the policy."""
    source = inspect.getsource(s4_takeover)
    assert '"takeoverable"' not in source
    for f in ("darkhosts/stages/s6_output.py", "watch.py", "freeze.py"):
        path = os.path.join(os.path.dirname(s4_takeover.__file__), "..", "..", f)
        assert 'verdict["takeoverable"]' not in open(path).read(), f


@pytest.mark.parametrize("served,grade,expected", [
    ("UNKNOWN", "HIGH", True),    # never observed what is on the slot
    ("NOTHING", "UNKNOWN", True),  # vacant, but nobody researched the mechanism
    ("APP", "UNKNOWN", True),
    ("NOTHING", "HIGH", False), ("NOTHING", "MEDIUM", False),
    ("NOTHING", "LOW", False), ("NOTHING", "NO", False), ("APP", "NO", False)])
def test_review_is_an_unobserved_slot_or_an_unresearched_mechanism(served, grade, expected):
    """Both are questions a human moves, by doing two different things: go look
    at what it serves, or go read the vendor's docs. A GRADED answer is
    published, not queued - re-reading the same body cannot improve it."""
    assert s4_takeover._needs_review(served, {"grade": grade, "via": None}) is expected


def test_review_is_never_assigned_outside_its_derivation():
    """`review` was an independent boolean at nine return sites, which is how it
    drifted from what it claimed to mean. Every emission must be the one call."""
    source = inspect.getsource(s4_takeover)
    emitted = lambda key: {m.strip().rstrip(",")
                           for m in re.findall(rf'"{key}":([^\n]*)', source)}
    assert emitted("review") == {"_needs_review(served, claimable)"}
    # ...and no later mutation of an already-built verdict. `reason` IS patched
    # that way in _stub_lookup, so the shape is available and would not look out
    # of place - which is exactly why it is worth forbidding here.
    for key in ("review", "served", "claimable"):
        assert not re.search(rf'\["{key}"\]\s*=[^=]', source), key


def test_every_verdict_row_satisfies_both_derivations(tmp_path):
    """End to end, over a mixed batch: no path through the judge may produce a
    row whose booleans disagree with the fields they are views over."""
    hosts = [
        ("ghost.example.com", DARK, "NO_DNS", None, None),
        ("mcp.example.com", _dark_via(AZURE_PLAIN), "DANGLING_CNAME", None, None),
        ("u.github.io", LIVE, "ALIVE", PAGES_NO_SITE, 404),
        ("taken.vercel.app", LIVE, "ALIVE", "<html>a real app</html>", 200),
        ("quiet.up.railway.app", LIVE, "ALIVE", None, None),
    ]
    state, seen = [], set()
    for host, dns, resolution, body, status in hosts:
        state.append({"target_id": f"{host}:443", "host": host, "port": 443,
                      "resolution_status": resolution, "evidence": {"reason": "t"}})
        _capture(tmp_path, host, dns)
        if body is not None:
            _capture(tmp_path, host, dns, "/", "GET", body, status)
    write_stage(str(tmp_path / "03_state.json"), state)
    out = tmp_path / "04_verdicts.json"
    s4_takeover.run(input_path=str(tmp_path / "03_state.json"),
                    captures_path=str(tmp_path / "02_captures.jsonl"),
                    output_path=str(out), seed_path="", contact=CONTACT,
                    client=NoNetwork(), rdap_bootstrap={"services": []}, degate=True)
    rows = read_stage(str(out))
    assert len(rows) == len(hosts)
    for row in rows:
        v = row["verdict"]
        seen.add(v["served"])
        assert v["served"] in ("NOTHING", "APP", "UNKNOWN"), row
        assert v["claimable"]["grade"] in s4_takeover._GRADE_RANK, row
        assert v["claimable"]["via"] in (None, "rdap", "custom_domain", "tenant_slot")
        assert "takeoverable" not in v, v
        assert v["review"] is s4_takeover._needs_review(v["served"], v["claimable"])
    assert seen == {"NOTHING", "APP", "UNKNOWN"}, "the batch must exercise all three"


# ---- the regression the 405 filter exists for -------------------------

def test_a_github_pages_slot_is_never_APP_off_a_method_refusal(tmp_path):
    """9 github.io names in the arms answer the Pages fingerprint on GET and an
    nginx "405 Not Allowed" on POST/MODERN, because stage 2 probes every path
    with all three. A 405 is the transport refusing a METHOD; reading it as an
    app on the slot scores a confident false negative on a name that may be wide
    open, which is the dangerous direction.

    `served` inherits that filter rather than restating it, so this pins the
    whole chain: the fold refuses the 405, the fingerprint matches the GET, and
    the row comes out NOTHING/LOW - never APP."""
    host = "someuser.github.io"
    write_stage(str(tmp_path / "03_state.json"),
                [{"target_id": f"{host}:443", "host": host, "port": 443,
                  "resolution_status": "ALIVE", "evidence": {"reason": "t"}}])
    _capture(tmp_path, host, LIVE)
    _capture(tmp_path, host, LIVE, "/", "POST", "405 Not Allowed", 405)
    _capture(tmp_path, host, LIVE, "/mcp", "MODERN", "405 Not Allowed", 405)
    _capture(tmp_path, host, LIVE, "/", "GET", PAGES_NO_SITE, 404)

    ev = s4_takeover._load_host_evidence(str(tmp_path / "02_captures.jsonl"))
    assert ev[host] == (PAGES_NO_SITE, 404, False), "no 405 may prove occupancy"

    out = tmp_path / "04_verdicts.json"
    s4_takeover.run(input_path=str(tmp_path / "03_state.json"),
                    captures_path=str(tmp_path / "02_captures.jsonl"),
                    output_path=str(out), seed_path="", contact=CONTACT,
                    client=NoNetwork(), rdap_bootstrap={"services": []}, degate=True)
    v = read_stage(str(out))[0]["verdict"]
    assert v["served"] == "NOTHING"
    assert v["claimable"] == {"grade": "LOW", "via": "tenant_slot", "reason": None}
    assert is_claim(v) is False
    assert v["review"] is False


# Google Cloud Storage was in this list until the derivation replaced the
# field, and dropping it is the point: its `confirmation` said `not_claimable`
# while `body_fingerprint: "NoSuchBucket"` sat in the same entry. The stored
# field had drifted from the evidence beside it. Derived, it cannot.
@pytest.mark.parametrize("name", ["Tumblr", "Azure Traffic Manager",
                                  "Cloudflare Pages", "Render"])
def test_a_high_grade_survives_having_no_way_to_confirm_it(name):
    """`claimable` and `auto_confirmable` answer different questions, and the
    grade answers only the first.

    These five document a claimable tenant slot but hold no fingerprint and no
    target_nxdomain, so nothing here can show it without a human. Earlier today
    that capped the grade at MEDIUM - which stated a shortcoming of OURS as a
    fact about the platform. Google Cloud Storage is the case that makes it
    plainly wrong: a documented, seconds-long release window, graded down
    because we lack a body to match.

    So the grade stays HIGH and confirmability is asked separately, at publish
    time. What still protects the dark lane is narrower and real: with no
    fingerprint there is nothing to match, so no GET is spent and `served`
    cannot be measured as NOTHING - the row reaches review, not a finding.
    """
    entry = _entry(name)
    assert entry["claim_tenant_slot"] == "HIGH"
    assert not auto_confirmable(entry)
    graded = s4_takeover._claimable(
        "NOT_APPLICABLE", ["x." + entry["cname_patterns"][0].lstrip("*.")], entry,
        _mech_for(entry, "x." + entry["cname_patterns"][0].lstrip("*.")),
        "x." + entry["cname_patterns"][0].lstrip("*."))
    assert graded["grade"] == "HIGH", graded


def test_but_an_unregistered_domain_needs_no_platform_to_confirm_it():
    """The rdap route is exempt: the RDAP answer IS the confirmation, so it
    does not borrow a platform's fingerprint and must not be gated on one."""
    high = {"grade": "HIGH", "via": "rdap", "reason": None}
    assert is_claim({"served": "NOTHING", "claimable": high}) is True
    assert s4_takeover._rdap_route("UNREGISTERED") == ("HIGH", None)


def test_no_predicate_compares_a_graded_mechanism_to_a_boolean():
    """The bug species this file has now seen four times, caught statically.

    The mechanisms were tri-state booleans and became graded strings. Every
    predicate still written `mech(...) is True` / `is False` silently became a
    CONSTANT - `is not True` holds for every string, `is True` for none - and
    none of them failed loudly. Three went inert together in one commit:
    `mech_live` (stopped spending a GET it should spend), the clean-negative
    branch (stopped firing), and the mechanism-confirmed branch (no row could
    reach that reason again). A fourth, `_settled_negative`, went with them.

    `is`-comparison against a graded value is always a mistake now, so forbid
    the shape rather than trusting the next reader to notice.
    """
    # Comments are stripped: two of them quote the retired shape on purpose,
    # as the record of what went wrong. It is the CODE that must not carry it.
    code = "\n".join(line.split("#", 1)[0]
                     for line in inspect.getsource(s4_takeover).splitlines())
    bad = re.findall(r'mech\([^)]*\)\s+is\s+(?:not\s+)?(?:True|False|None)', code)
    assert not bad, bad
    # ...and the positive test is one named helper, not an inline comparison
    # repeated at three sites that can drift apart: the def plus 3 call sites.
    assert code.count("_possible(mech,") == 4
