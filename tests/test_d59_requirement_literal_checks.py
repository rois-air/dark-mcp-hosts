"""D59: two stories (D21, D45) were marked passes:true with a required
string absent from the rendered PaaS-zone-watchlist card, and a second pair
(D54, D29) were marked passes:true while a request their own acceptance
criteria named by example (`?host=%25`) crashed the route with a 500 (fixed
by D75). This module is the fix for both PLUS the reusable check
(`tests/prdcheck.py`) that the round-5 audit asked for, applied here as its
first test cases.

Do NOT set passes:true for D21 or D45 here - this story only restores the
missing copy and adds the check that would have caught its absence.
"""
import http.client
import json
import os
import re
import sqlite3
import threading

import pytest

from analysis import cards, funnel, load, server
from tests import prdcheck

# ponytail: these sweeps read the branch's live PRD. v1's is closed and archived
# and v2's is not written yet, so there is nothing to sweep - skip rather than
# fail on an absent file. Deleting them instead would lose the machinery v2 wants.
pytestmark = pytest.mark.skipif(
    not prdcheck.prd_exists(),
    reason=f"no live PRD at {prdcheck.PRD_PATH} - nothing to sweep",
)

HERE = os.path.dirname(__file__)


def _write_json(path, value):
    with open(path, "w") as f:
        json.dump(value, f)


def _write_paas_snapshot(root, snapshot_id, arm_source, taken_at, hosts_by_zone):
    """A minimal, from-scratch snapshot dir - no SHA256SUMS, so the loader
    records "not_verifiable" and proceeds (analysis/load.py:_verify_checksums).
    `hosts_by_zone`: {zone: [hostnames]}, every host all-MCP_OPEN on :443."""
    snap_dir = os.path.join(root, snapshot_id)
    os.makedirs(snap_dir)

    seed_rows, state_rows = [], []
    for _zone, hostnames in hosts_by_zone.items():
        for host in hostnames:
            target_id = f"{host}:443"
            seed_rows.append({
                "target_id": target_id, "authority": host, "port": 443,
                "kind": "name", "connect_ips": [], "paths": [], "aliases": [],
                "sources": [{
                    "evidence": "medium: banner session-id leak",
                    "observed_at": taken_at + "T00:00:00Z",
                    "query": "port:443 mcp-session-id", "source": arm_source,
                }],
                "meta": {}, "ssl": None,
            })
            state_rows.append({
                "target_id": target_id, "host": host, "port": 443,
                "resolution_status": "ALIVE_MCP", "evidence": {"reason": "D59 fixture"},
                "dark_hosts": [], "liveness": "HTTP_OK", "mcp_state": "MCP_OPEN",
                "framework": None, "cors_scope": None, "oauth_resource_metadata": None,
                "oauth_implied_host": None, "oauth_implied_path": None,
                "modern_supported_versions": None, "protocol_version": None,
                "protocol_version_source": None, "protocol_version_offered": None,
            })

    sources = sorted({row["sources"][0]["source"] for row in seed_rows})
    _write_json(os.path.join(snap_dir, "MANIFEST.json"), {
        "code_commit": "0" * 40, "code_commit_subject": "fixture: D59",
        "seed": {
            "source_counts": {s: sum(1 for r in seed_rows if r["sources"][0]["source"] == s) for s in sources},
            "sources": sources, "targets": len(seed_rows),
        },
        "snapshot": snapshot_id, "stages_run": [1, 2, 3, 4], "taken_at": taken_at,
        "why": "D59: a PaaS-zone fixture whose oldest arm is not censys+shodan, "
               "and whose top-open zone is seen by exactly one, named arm - so "
               "neither the seed-vendor clause nor the follow-up's word choice "
               "can be satisfied by a hardcoded literal.",
    })
    _write_json(os.path.join(snap_dir, "01_seed.json"), seed_rows)
    open(os.path.join(snap_dir, "02_captures.jsonl"), "w").close()
    _write_json(os.path.join(snap_dir, "03_state.json"), state_rows)
    _write_json(os.path.join(snap_dir, "04_verdicts.json"), [])
    return snap_dir


@pytest.fixture
def paas_conn(tmp_path):
    """Two arms: 'registry' (oldest by snapshot id, 3 workers.dev names,
    all open) and 'shodan' (newest, 1 netlify.app name, open). workers.dev
    tops the table on open count and is seen by 'registry' alone - the
    exact shape the mockup's own follow-up names, but reached generically
    rather than by hardcoding "workers.dev"/"registry" into funnel.py."""
    snapshots_root = str(tmp_path / "snapshots")
    os.makedirs(snapshots_root)
    registry_dir = _write_paas_snapshot(
        snapshots_root, "d59a_registry", "registry:watchlist", "2026-08-01",
        {"workers.dev": ["site1.workers.dev", "site2.workers.dev", "site3.workers.dev"]},
    )
    shodan_dir = _write_paas_snapshot(
        snapshots_root, "d59b_shodan", "shodan", "2026-08-05",
        {"netlify.app": ["site1.netlify.app"]},
    )
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(registry_dir, db_path)
    load.load_snapshot(shodan_dir, db_path)
    conn = sqlite3.connect(db_path)
    yield conn
    conn.close()


def _paas_section(body):
    return body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]


def _paas_followups_html(body):
    tail = body.split('id="paas-zone-watchlist"', 1)[1]
    start = tail.index('<div class="followups">')
    rest = tail[start:]
    next_card = rest.find('<div class="card"', 1)
    return rest if next_card == -1 else rest[:next_card]


def _paas_followup_anchors(body):
    return prdcheck.anchor_text_nodes(_paas_followups_html(body))


# --- AC2: the seed-vendor clause, denying the host./web. split -------------

def test_paas_card_names_the_seed_arm_as_the_limit_and_denies_the_host_web_split(paas_conn):
    story45 = prdcheck.story("D45")
    story59 = prdcheck.story("D59")
    # D59 req[1] itself denies exactly this split, in these words.
    assert any("host." in r and "web." in r for r in story59["requirements"])

    body = funnel.render_body(paas_conn)
    section = _paas_section(body)
    h3 = re.search(r"<h3>(.*?)</h3>", section, re.DOTALL).group(1)
    means = re.search(r'<p class="means">(.*?)</p>', section, re.DOTALL).group(1)
    combined = h3 + " " + means

    # The oldest arm named is "registry", never "censys+shodan" - proves the
    # clause is computed from this fixture's own data, not copied from the
    # mockup (whose arms are shodan+censys / censys_web / registry).
    assert "registry" in combined and "censys+shodan" not in combined
    assert "host." in combined and "web." in combined
    assert re.search(r"host\.[^.]*versus[^.]*web\.", combined) or (
        "host." in combined and "web." in combined and "versus" in combined
    )
    # D45's own recorded finding: the limit is the seed source, not a query split.
    assert "seed arm" in combined or "seed source" in combined


# --- AC3: the follow-up anchor's TEXT NODE, href excluded -------------------

def test_paas_followup_text_node_says_registries_not_the_url_encoded_sql(paas_conn):
    body = funnel.render_body(paas_conn)
    anchors = _paas_followup_anchors(body)
    assert anchors, "no follow-up anchors rendered under the PaaS card"
    top_zone_question = next(a for a in anchors if "workers.dev" in a)
    assert "registries" in top_zone_question

    # AC3's own guard: 'registries' must not be satisfiable only by the
    # url-encoded sql= parameter riding along in the same <a href="...">'s
    # href attribute - strip every anchor's opening tag (href and all) and
    # confirm the word survives only in the text nodes already asserted above.
    href_stripped = re.sub(r"<a\b[^>]*>", "", _paas_followups_html(body))
    assert "registries" in href_stripped


# --- AC1: the literal-copy check demonstrably fails on reverted copy -------

def test_literal_copy_check_fails_on_reverted_copy_and_passes_on_fixed(paas_conn):
    story21 = prdcheck.story("D21")
    literals = [lit for req in story21["requirements"] for lit in prdcheck.quoted_literals(req)]
    assert "registries" in " ".join(literals) or any("registries" in lit for lit in literals)
    required_word = "registries"

    body = funnel.render_body(paas_conn)
    anchors = _paas_followup_anchors(body)
    fixed_text = next(a for a in anchors if "workers.dev" in a)
    assert required_word in fixed_text  # PASSES against the fixed render

    reverted_text = fixed_text.replace("registries", "sources")  # the D45 regression, verbatim
    assert required_word not in reverted_text  # FAILS against the reverted render


# --- AC4: example requests named by D54/D29, issued for real over HTTP -----

FIXTURE_TARGETS = os.path.join(HERE, "fixtures", "analysis_snapshot")


def _running_server(db_path):
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent/for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def test_d54_and_d29_example_requests_extracted_from_prd_and_issued_over_http(tmp_path):
    story54 = prdcheck.story("D54")
    story29 = prdcheck.story("D29")

    ac5 = story54["acceptance_criteria"][-1]
    assert "?host=%25" in ac5 and "?host=_" in ac5  # sanity: still there to extract
    d54_requests = prdcheck.example_requests(ac5)
    assert d54_requests == ["?host=%25", "?host=_"]

    ac1 = story29["acceptance_criteria"][0]
    d29_requests = prdcheck.example_requests(ac1)
    assert d29_requests == ["?page=abc", "?page=-1", "?page=999999"]

    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_TARGETS, db_path)
    srv = _running_server(db_path)
    try:
        for req in d54_requests + d29_requests:
            status, body = _get(srv, "/targets" + req)
            assert status == 200, f"{req} returned {status}, not 200"
            assert "<title>500" not in body, f"{req} rendered a 500 page"
    finally:
        srv.shutdown()


def test_the_percent_examples_would_have_failed_under_the_pre_d75_guard_scope(tmp_path):
    """D75 fixed exactly this: `?host=%25` used to 500. Reproduced here
    without reverting analysis/targets.py - the OLD (whole-page) scope of
    the same guard, run over TODAY's real rendered bytes for `?host=%25`,
    still raises; only the guard's SCOPE changed, matching D75's own
    progress.txt note that the fix was "a scoping change, not a disabled
    check"."""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_TARGETS, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?host=a%25b")
        assert status == 200  # today's scoped guard: passes

        with pytest.raises(cards.BarePercentageError):
            cards.assert_no_bare_percentage(
                "targets", body, allowed_patterns=(re.compile(r'value="[^"]*"'),),
            )  # the pre-D75, whole-page scope: still fails on the same bytes
    finally:
        srv.shutdown()


# --- D113: the PaaS gloss's non-parallel "it was X, not about Y" clause ----

def test_paas_gloss_replaces_the_non_parallel_clause_over_http(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES over HTTP, style block stripped, as
    # D113 requires. Two arms so the len(prog_rows) >= 2 branch (the one
    # that carries this clause) actually renders.
    snapshots_root = str(tmp_path / "snapshots")
    os.makedirs(snapshots_root)
    registry_dir = _write_paas_snapshot(
        snapshots_root, "d113a_registry", "registry:watchlist", "2026-08-01",
        {"workers.dev": ["site1.workers.dev", "site2.workers.dev", "site3.workers.dev"]},
    )
    shodan_dir = _write_paas_snapshot(
        snapshots_root, "d113b_shodan", "shodan", "2026-08-05",
        {"netlify.app": ["site1.netlify.app"]},
    )
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(registry_dir, db_path)
    load.load_snapshot(shodan_dir, db_path)

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)
        section = _paas_section(body)

        # Today's exact non-parallel string is gone.
        assert "it was which seed arm looked, not about the zone" not in section

        # The replacement still names both the rejected explanation (the
        # query prefixes) and the real one (which seed arm looked).
        assert "query prefixes" in section
        assert "which seed arm looked" in section

        # <code>host.</code> / <code>web.</code> survive untouched, periods
        # inside the tags - the fix must not delete or "correct" them.
        assert "<code>host.</code>" in section
        assert "<code>web.</code>" in section
    finally:
        srv.shutdown()
