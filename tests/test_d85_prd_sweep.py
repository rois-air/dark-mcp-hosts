"""D85: D59 landed a reusable check (`tests/prdcheck.py`) but only one test
applies it, to the two stories (D54, D29) it happened to be written from.
Measured with that same extractor, over the SAME field set D59 itself
reads from (description/requirements/acceptance_criteria - never `title`,
a label rather than a requirement, and never `notes`, freeform commentary):
today's committed prd.json names 52 example requests across 24 D-stories,
and 258 distinct quoted literals. Nothing swept the other 22 stories'
requests, or any literal project-wide, before this module.

Scope is the `D` (dashboard) stories only. A `T` story names the darkhosts
CLI pipeline's own surfaces - an external registry URL (T16's
`?version=latest`), a `python -m analysis sql` invocation - which have no
HTTP route on the dashboard's `analysis.server` to issue a request against,
and this project's tests may not open a live network socket at all
(test_no_network_at_import). The dashboard's own `sql.py` (D05) is the same
kind of exception in miniature: its one named example, `?mode=ro`, is a
sqlite connection URI flag, not an HTTP query parameter - issuing it as a
harmless, ignored `GET /targets?mode=ro` is how the sweep below treats it,
and it returns 200 exactly like every other request whose parameter isn't
one a route happens to read.
"""
import html
import http.client
import json
import os
import re
import sqlite3
import threading

import pytest

from analysis import funnel, load, runs, server, targets
from tests import prdcheck

HERE = os.path.dirname(__file__)

# The same four-fixture combination test_analysis_funnel.py's own `conn`
# fixture uses - the broadest committed fixture set this repo already
# exercises the funnel/targets/runs/drill renderers against.
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")
FIXTURE_D09 = os.path.join(HERE, "fixtures", "analysis_snapshot_d09")
FIXTURE_EXTRA = os.path.join(HERE, "fixtures", "analysis_snapshot_d08_extra")
WATCH_DIR = os.path.join(HERE, "fixtures", "watch")

EXEMPTIONS_PATH = os.path.join(HERE, "prd_literal_exemptions.json")

_STATUS_RE = re.compile(r"HTTP (\d{3})")
_LEADING_PATH_RE = re.compile(r"(/[A-Za-z][\w-]*)$")

# Fields D59's own docstring names as what a criterion is: description
# (context/history), requirements, acceptance_criteria. `title` is a label
# and `notes` is freeform commentary - neither binds a page to anything.
_SCANNED_FIELDS = ("description", "requirements", "acceptance_criteria")


def _story_field_texts(story):
    """(field_name, text) for every string D85 sweeps in one story."""
    out = []
    for field in _SCANNED_FIELDS:
        value = story.get(field) or ""
        texts = value if isinstance(value, list) else [value]
        for text in texts:
            if text:
                out.append((field, text))
    return out


def _dashboard_stories(stories):
    return [s for s in stories if s["id"].startswith("D")]


def infer_route(text, request):
    """The path immediately before `request` in `text` when the story wrote
    one out (e.g. '/drill?snapshot=...'), otherwise a default: /drill for a
    q= or sql= chat parameter, /targets (the one route accepting nearly
    every other named filter key) for everything else. Never a per-story
    lookup table - it reads the same sentence the request itself came
    from."""
    idx = text.find(request)
    if idx > 0:
        m = _LEADING_PATH_RE.search(text[:idx])
        if m:
            return m.group(1)
    param_names = re.findall(r"([A-Za-z_][\w.]*)=", request)
    if "q" in param_names or "sql" in param_names:
        return "/drill"
    return "/targets"


def expected_status(field_name, text):
    """The HTTP status an ACCEPTANCE CRITERION states, else None (the
    sweep then defaults to 200 with no <title>500 document). Only
    `acceptance_criteria` text is read for this: `description` narrates
    history, often the BROKEN behaviour a story exists to fix (D29's own
    description names 'HTTP 000' - the pre-fix defect, not a requirement),
    and treating that as a target would pin the regression instead of the
    fix."""
    if field_name != "acceptance_criteria":
        return None
    m = _STATUS_RE.search(text)
    return int(m.group(1)) if m else None


def extract_all_examples(stories):
    """Every (story_id, request, route, expected_status) a D-story names,
    request deduplicated per story in first-seen order - example_requests'
    own contract, applied across every scanned field of the story rather
    than one hand-picked criterion."""
    out = []
    for story in _dashboard_stories(stories):
        seen = []
        for field_name, text in _story_field_texts(story):
            for request in prdcheck.example_requests(text):
                if request in seen:
                    continue
                seen.append(request)
                out.append((
                    story["id"], request,
                    infer_route(text, request),
                    expected_status(field_name, text),
                ))
    return out


def extract_all_literals(stories):
    """Every distinct quoted literal a D-story names, project-wide -
    checking presence is a function of the string, not of which of the 382
    occurrences produced it."""
    literals = set()
    for story in _dashboard_stories(stories):
        for _field_name, text in _story_field_texts(story):
            literals.update(prdcheck.quoted_literals(text))
    return literals


# --- HTTP plumbing ----------------------------------------------------------

@pytest.fixture(scope="module")
def sweep_server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("d85_sweep")
    db_path = str(tmp / "census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE_D09, FIXTURE_EXTRA):
        load.load_snapshot(fixture, db_path)
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/for-tests", watch_dir=WATCH_DIR,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def issue_and_check(srv, story_id, request, route, status):
    """Issues `route + request` for real and asserts the story's own stated
    status (default 200, no <title>500 document). Never skipped: a request
    naming a route or parameter this server doesn't implement surfaces
    HERE as a failure, not as silence."""
    got_status, body = _get(srv, route + request)
    if status is not None:
        assert got_status == status, (
            f"{story_id}: GET {route}{request} returned {got_status}, story states HTTP {status}"
        )
    else:
        assert got_status == 200, f"{story_id}: GET {route}{request} returned {got_status}, not 200"
        assert "<title>500" not in body, f"{story_id}: GET {route}{request} rendered a 500 page"


# --- AC1: the count is derived, not hardcoded, and is 52/24 today ----------

def test_the_extractor_names_52_example_requests_across_24_D_stories_today():
    prd = prdcheck.load_prd()
    examples = extract_all_examples(prd["stories"])
    story_ids = {sid for sid, _req, _route, _status in examples}
    assert len(examples) == 52
    assert len(story_ids) == 24


def test_every_named_example_request_is_issued_over_http_against_a_live_server(sweep_server):
    prd = prdcheck.load_prd()
    examples = extract_all_examples(prd["stories"])
    assert len(examples) >= 52  # derived at test time - rises as stories are added
    for story_id, request, route, status in examples:
        issue_and_check(sweep_server, story_id, request, route, status)


# --- AC2: an unroutable request fails loudly, on a SCRATCH copy only -------

def test_a_deliberately_unroutable_request_fails_loudly_rather_than_skipping(sweep_server):
    """A scratch story - never written into the real prd.json - naming the
    exact `?nonexistent_param=x` request from D85's own acceptance
    criterion, against a route this server has never implemented. The old
    (pre-D85) failure mode was that nothing walked this story's text at
    all, so a claim like this would simply never be checked - silently
    skipped, not failed. Running it through the SAME extract_all_examples /
    issue_and_check pipeline the real 52 use (no special-cased logic for
    this test) proves the pipeline actually evaluates a bad claim instead
    of vacuously passing it."""
    scratch_story = {
        "id": "D-SCRATCH-UNROUTABLE",
        "description": "",
        "requirements": [],
        "acceptance_criteria": [
            "GET /this-route-does-not-exist?nonexistent_param=x returns HTTP 200."
        ],
    }
    examples = extract_all_examples([scratch_story])
    assert examples == [(
        "D-SCRATCH-UNROUTABLE", "?nonexistent_param=x",
        "/this-route-does-not-exist", 200,
    )]
    story_id, request, route, status = examples[0]
    assert story_id == "D-SCRATCH-UNROUTABLE"
    with pytest.raises(AssertionError):
        issue_and_check(sweep_server, story_id, request, route, status)


# --- AC3: every quoted literal is asserted or exempted, never neither -----

@pytest.fixture(scope="module")
def rendered_corpus(sweep_server):
    """The union of every route's rendered bytes, HTML-entity-decoded too
    (mockup's own '&' becomes '&amp;' on the wire - checking only the raw
    escaped form would misfile genuine copy like the nav's own
    'Drilldown & chat' as unrenderable)."""
    conn = sqlite3.connect(sweep_server.db_path)
    try:
        bodies = [
            funnel.render_body(conn, watch_dir=WATCH_DIR),
            targets.render_body(conn, "", now=targets.census_now(conn)),
            runs.render_runs_body(conn),
        ]
        snapshot = conn.execute("SELECT DISTINCT snapshot FROM seed LIMIT 1").fetchone()[0]
        bodies.append(runs.render_drilldown_body(conn, snapshot, extra_html="", note=None))
    finally:
        conn.close()
    combined = "\n".join(bodies)
    return combined + "\n" + html.unescape(combined)


def _load_exemptions():
    with open(EXEMPTIONS_PATH) as f:
        return json.load(f)


def test_every_quoted_literal_is_asserted_against_rendered_bytes_or_exempted_with_a_reason(
    rendered_corpus,
):
    prd = prdcheck.load_prd()
    literals = extract_all_literals(prd["stories"])
    exemptions = _load_exemptions()

    asserted = {lit for lit in literals if lit in rendered_corpus}
    exempted = {lit for lit in literals if lit in exemptions}
    uncovered = literals - asserted - exempted

    assert not uncovered, (
        f"{len(uncovered)} quoted literal(s) are neither found in the rendered dashboard "
        f"nor listed in {os.path.basename(EXEMPTIONS_PATH)}: {sorted(uncovered)[:10]}"
    )
    # Every exemption reason is real prose, one line, never blank.
    for lit, reason in exemptions.items():
        assert isinstance(reason, str) and reason.strip() and "\n" not in reason, lit


def test_exemption_file_carries_no_dead_entries_for_todays_prd():
    """A committed exemption is reviewable only while it still points at a
    literal that actually exists - a stale entry (the story's wording
    changed, or it was deleted) should be pruned, not accumulate."""
    prd = prdcheck.load_prd()
    literals = extract_all_literals(prd["stories"])
    exemptions = _load_exemptions()
    stale = set(exemptions) - literals
    assert not stale, f"{len(stale)} exemption(s) no longer match any literal in prd.json: {sorted(stale)[:10]}"
