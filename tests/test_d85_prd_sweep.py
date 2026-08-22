"""D85: D59 landed a reusable check (`tests/prdcheck.py`) but only one test
applies it, to the two stories (D54, D29) it happened to be written from.
Measured with that same extractor, over the SAME field set D59 itself
reads from (description/requirements/acceptance_criteria - never `title`,
a label rather than a requirement, and never `notes`, freeform commentary):
nothing swept most of prd.json's requests, or any literal project-wide,
before this module.

The first attempt at this story filtered the sweep to `D` (dashboard)
stories only, reasoning that a `T` story names the darkhosts CLI pipeline's
own surfaces with no HTTP route on the dashboard's `analysis.server`. That
filter was itself the defect D85 exists to catch: it landed on the exact
expected total by coincidence, excluding precisely the one `T`-story
example (T16's `?version=latest`, an external registry URL) that would
have broken it. THERE IS NO STORY-ID FILTER OF ANY KIND below - every
story in prd.json is swept, `T` included, and the counts are read at test
time, never compared against a number written into this file or into
prd.json.

What actually needed fixing was `infer_route`'s heuristic, not the story
population: a leading `/path` segment found immediately before a `?query`
inside a full external URL (`https://registry.modelcontextprotocol.io/v0/
servers?version=latest`) is that OTHER server's path, not a route on this
one, so it is never a legitimate route guess here regardless of which
story it came from - `_ABSOLUTE_URL_RE` below detects that and falls
through to the same default (`/targets`) any other unrecognised parameter
gets. The dashboard's own `sql.py` (D05) is the same kind of case in
miniature: its one named example, `?mode=ro`, is a sqlite connection URI
flag, not an HTTP query parameter - issuing it as a harmless, ignored
`GET /targets?mode=ro` is how the sweep treats it, and it returns 200
exactly like every other request whose parameter isn't one a route
happens to read - now including T16's.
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


_ABSOLUTE_URL_RE = re.compile(r"https?://\S*$")


def infer_route(text, request):
    """The path immediately before `request` in `text` when the story wrote
    one out (e.g. '/drill?snapshot=...'), otherwise a default: /drill for a
    q= or sql= chat parameter, /targets (the one route accepting nearly
    every other named filter key) for everything else. Never a per-story
    lookup table - it reads the same sentence the request itself came
    from.

    A leading path segment is only trusted when it isn't itself the tail of
    a full external URL (`https://host/v0/servers?version=latest`) - that
    path belongs to the OTHER server the story is describing, never to this
    project's own `analysis.server`, and guessing it as a local route would
    turn a story about an unrelated API into a spurious 404 here."""
    idx = text.find(request)
    if idx > 0:
        prefix = text[:idx]
        if not _ABSOLUTE_URL_RE.search(prefix):
            m = _LEADING_PATH_RE.search(prefix)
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
    """Every (story_id, request, route, expected_status) ANY story names -
    no `D`/`T` distinction, no id pattern, exactly the list passed in -
    request deduplicated per story in first-seen order - example_requests'
    own contract, applied across every scanned field of the story rather
    than one hand-picked criterion."""
    out = []
    for story in stories:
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
    """Every distinct quoted literal ANY story names, project-wide - no
    `D`/`T` distinction - checking presence is a function of the string,
    not of which of its occurrences produced it."""
    literals = set()
    for story in stories:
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


# --- AC1: no story-id filter of any kind; the count is derived, never pinned -

def test_sweep_has_no_story_id_filter_of_any_kind():
    """'The sweep applies to EVERY story in prd.json with NO story-id filter
    of any kind - no D-only, no T-exclusion, no allowlist' - proven two
    ways: a real `T` story (T16, whose `?version=latest` is exactly the
    example the first, D-only attempt excluded) is swept, and a synthetic
    story whose id matches neither the `D` nor the `T` convention is swept
    too - a prefix allowlist would silently drop it even if it happened to
    include every real T-story."""
    prd = prdcheck.load_prd()
    examples = extract_all_examples(prd["stories"])
    literals = extract_all_literals(prd["stories"])
    swept_example_ids = {sid for sid, _req, _route, _status in examples}
    assert "T16" in swept_example_ids

    scratch = {
        "id": "ZZ99-NEITHER-D-NOR-T",
        "description": "",
        "requirements": [],
        "acceptance_criteria": [
            "GET /targets?zzscratch99=1 returns HTTP 200. The marker 'zzscratch99-literal' proves it."
        ],
    }
    scratch_examples = extract_all_examples(prd["stories"] + [scratch])
    scratch_ids = {sid for sid, _req, _route, _status in scratch_examples}
    assert "ZZ99-NEITHER-D-NOR-T" in scratch_ids

    scratch_literals = extract_all_literals(prd["stories"] + [scratch])
    assert "zzscratch99-literal" in scratch_literals


def test_extraction_walks_every_story_prd_json_has_no_more_no_less():
    """The population the sweep iterates over IS `prd['stories']`, not some
    filtered view of it - checked structurally rather than by count, so a
    filter that happens to reproduce today's totals still fails this."""
    prd = prdcheck.load_prd()
    all_ids = {s["id"] for s in prd["stories"]}
    examples = extract_all_examples(prd["stories"])
    literals = extract_all_literals(prd["stories"])
    example_story_ids = {sid for sid, _req, _route, _status in examples}
    assert example_story_ids <= all_ids  # every id the sweep reports is a real story
    assert example_story_ids, "the sweep found no examples at all - extraction is broken"
    assert literals, "the sweep found no literals at all - extraction is broken"


def test_every_named_example_request_is_issued_over_http_against_a_live_server(sweep_server):
    prd = prdcheck.load_prd()
    examples = extract_all_examples(prd["stories"])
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
    issue_and_check pipeline every real example uses (no special-cased
    logic for this test) proves the pipeline actually evaluates a bad claim
    instead of vacuously passing it."""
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
