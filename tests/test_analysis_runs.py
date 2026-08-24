"""D11: the Runs screen (overlap matrix + per-run funnels) and the
single-run drilldown route (mockup.html #runs / #drill).

Fully offline: every fixture is committed under tests/fixtures/. No network,
no live DB, no `claude` subprocess.
"""
import html
import html.parser
import os
import re
import sqlite3

import pytest

from analysis import derivations, funnel, load, runs, server, sql

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_2")
FIXTURE_LEGACY = os.path.join(HERE, "fixtures", "analysis_snapshot_d11_legacy")
FIXTURE_ORPHAN = os.path.join(HERE, "fixtures", "analysis_snapshot_d23_orphan")
# D03's own overlap fixture pair - shared.example:443 is seen by both.
FIXTURE_RUN1 = os.path.join(HERE, "fixtures", "analysis_snapshot_3")
FIXTURE_RUN2 = os.path.join(HERE, "fixtures", "analysis_snapshot_4")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B, FIXTURE_LEGACY):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def conn(db_path):
    c = sqlite3.connect(db_path)
    yield c
    c.close()


@pytest.fixture
def orphan_db_path(tmp_path):
    path = str(tmp_path / "census_orphan.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B, FIXTURE_LEGACY, FIXTURE_ORPHAN):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def orphan_conn(orphan_db_path):
    c = sqlite3.connect(orphan_db_path)
    yield c
    c.close()


# --- list_runs: code_commit + source_counts, absence recorded not an error ----

def test_list_runs_carries_code_commit_and_source_counts(conn):
    rows = {r["snapshot"]: r for r in runs.list_runs(conn)}
    assert rows["analysis_snapshot"]["code_commit"] == "0" * 40
    assert rows["analysis_snapshot"]["targets"] == 12
    assert rows["analysis_snapshot"]["source_counts"] == {"censys": 4, "shodan": 8}


def test_manifest_lacking_source_counts_and_code_commit_renders_absence_not_an_error(conn):
    # analysis_snapshot_d11_legacy has a legacy `seed.source` manifest with no
    # `source_counts` and no `code_commit` key at all - loading it must not
    # raise, and both must come back as an explicit absence, never a guess.
    rows = {r["snapshot"]: r for r in runs.list_runs(conn)}
    legacy = rows["analysis_snapshot_d11_legacy"]
    assert legacy["code_commit"] is None
    assert legacy["source_counts"] == {}
    assert legacy["arm"] == "shodan"
    assert legacy["targets"] == 1


# --- D35: the per-source breakdown is not a partition, and must say so -------

def test_source_breakdown_states_it_is_not_a_partition_and_shows_the_sum(conn):
    run = next(r for r in runs.list_runs(conn) if r["snapshot"] == "analysis_snapshot")
    # This fixture's own sources happen to sum exactly to its target count
    # (12 == 12) - overridden here with an overlapping breakdown (16 > 12)
    # to exercise the real-world shape (a name listed by more than one
    # source), which the committed fixture doesn't carry.
    overcounted = {**run, "source_counts": {"censys": 8, "shodan": 8}}
    run_data = {**runs._per_run_funnel_data(conn, run), "run": overcounted}
    html = runs._per_run_funnel_html(run_data)
    assert "not a partition" in html
    assert "summing to 16" in html
    assert "against 12 targets" in html


def test_source_breakdown_absent_case_is_unchanged(conn):
    run = next(r for r in runs.list_runs(conn) if r["snapshot"] == "analysis_snapshot_d11_legacy")
    html = runs._per_run_funnel_html(runs._per_run_funnel_data(conn, run))
    assert "no per-source breakdown recorded on this manifest" in html


# --- overlap matrix: diagonal = row count, off-diagonal = true intersection ---

def test_overlap_matrix_diagonal_equals_each_runs_row_count(conn):
    snapshots, matrix = runs.overlap_matrix(conn)
    assert matrix["analysis_snapshot"]["analysis_snapshot"] == 12
    assert matrix["analysis_snapshot_2"]["analysis_snapshot_2"] == 3
    assert matrix["analysis_snapshot_d11_legacy"]["analysis_snapshot_d11_legacy"] == 1


def test_overlap_matrix_off_diagonal_matches_a_directly_computed_intersection(conn):
    ids_a = {r[0] for r in conn.execute(
        "SELECT target_id FROM seed WHERE snapshot='analysis_snapshot'"
    )}
    ids_b = {r[0] for r in conn.execute(
        "SELECT target_id FROM seed WHERE snapshot='analysis_snapshot_2'"
    )}
    directly_computed = len(ids_a & ids_b)
    assert directly_computed == 0  # the two fixtures are disjoint by construction

    _, matrix = runs.overlap_matrix(conn)
    assert matrix["analysis_snapshot"]["analysis_snapshot_2"] == directly_computed
    assert matrix["analysis_snapshot_2"]["analysis_snapshot"] == directly_computed


def test_overlap_matrix_off_diagonal_matches_intersection_for_an_overlapping_pair(conn):
    # Inject a target_id shared between two snapshots directly, bypassing
    # the fixtures (which are disjoint by construction), so the "matches a
    # directly computed intersection" criterion is checked against a
    # genuinely non-zero case too. Inserted into `state` (D23's chosen
    # grain for this matrix), not `seed`.
    conn.execute(
        "INSERT INTO state (target_id, host, port, arm, snapshot) "
        "VALUES ('shared.example:443','shared.example',443,'shodan','analysis_snapshot')"
    )
    conn.execute(
        "INSERT INTO state (target_id, host, port, arm, snapshot) "
        "VALUES ('shared.example:443','shared.example',443,'registry','analysis_snapshot_2')"
    )
    ids_a = {r[0] for r in conn.execute(
        "SELECT target_id FROM state WHERE snapshot='analysis_snapshot'"
    )}
    ids_b = {r[0] for r in conn.execute(
        "SELECT target_id FROM state WHERE snapshot='analysis_snapshot_2'"
    )}
    directly_computed = len(ids_a & ids_b)
    assert directly_computed == 1

    _, matrix = runs.overlap_matrix(conn)
    assert matrix["analysis_snapshot"]["analysis_snapshot_2"] == directly_computed


def test_overlap_followup_is_seeded_with_a_query_that_names_the_shared_targets(tmp_path):
    # D82: this followup used to be seeded with OVERLAP_SQL, whose columns
    # are (snapshot, snapshot, count) - it names no target at all, so a
    # "which targets are shared" question can't be answered by re-running
    # it. analysis_snapshot_3/_4 share exactly one target_id
    # (shared.example:443), the D03 fixture pair built to exercise overlap.
    from urllib.parse import unquote_plus

    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN1, db_path)
    load.load_snapshot(FIXTURE_RUN2, db_path)
    conn2 = sqlite3.connect(db_path)
    body = runs._overlap_card_html(runs.build_runs_payload(conn2)["overlap"])
    conn2.close()

    match = re.search(r'href="[^"]*sql=([^"&]+)[^"]*"[^>]*>Which \d+ targets are shared', body)
    assert match, "the overlap followup link is missing"
    seeded_sql = unquote_plus(match.group(1))
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "target_id" in result.columns
    assert list(result.rows) == [("shared.example:443", "analysis_snapshot_3,analysis_snapshot_4", 2)]


def test_multi_run_share_is_a_permitted_percentage_over_the_union(conn):
    multi, total = runs.multi_run_share(conn)
    assert multi == 0  # all three fixtures are pairwise disjoint
    assert total == 16  # 12 + 3 + 1 distinct target_ids


# --- per-run funnels: each run's own raw state split, never pooled -----------

def test_per_run_bands_are_computed_from_this_runs_own_state_rows_only(conn):
    confidence, access, total = runs.per_run_bands(conn, "analysis_snapshot")
    assert confidence == {"CONFIRMED": 2, "INDICATED": 1, "NONE": 9}
    assert access == {"OPEN": 2, "UNREACHED": 1}
    assert total == 12

    confidence_b, access_b, total_b = runs.per_run_bands(conn, "analysis_snapshot_2")
    assert confidence_b == {"CONFIRMED": 1, "NONE": 2}
    assert access_b == {"OPEN": 1}
    assert total_b == 3


def test_render_runs_body_shows_two_funnels_and_no_combined_trend(conn):
    body = runs.render_runs_body(conn)
    assert "analysis_snapshot" in body
    assert "analysis_snapshot_2" in body
    assert "12 targets" in body
    assert "3 targets" in body
    # 12 + 3 (the two funnel cards summed) must never appear as one trend
    # figure - 16 legitimately appears once, in the overlap headline, as the
    # union's own distinct-target count (DASHBOARD.md's one permitted
    # union-scoped percentage), never as a per-run sum.
    assert "15 targets" not in body


# --- single-run drilldown: code_commit, percentages, a complete partition ----

def test_state_distribution_rest_plus_top_sums_to_run_total(conn):
    top, rest_count, rest_states, total = runs.state_distribution(conn, "analysis_snapshot")
    assert total == 12
    assert sum(n for _, n in top) + rest_count == total
    assert rest_states == 1  # 5 distinct states total, top_n=4 shown


def test_state_distribution_with_fewer_states_than_top_n_has_no_rest(conn):
    top, rest_count, rest_states, total = runs.state_distribution(conn, "analysis_snapshot_2")
    assert total == 3
    assert rest_states == 0
    assert rest_count == 0
    assert sum(n for _, n in top) == total


def test_drilldown_body_renders_code_commit_and_a_percentage_column(conn):
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    # D36: a full 40-char commit is unreadable next to the mockup's 7-char
    # form (its own drill header prints `code_commit c683ac8`).
    assert "0" * 7 in body
    assert "0" * 40 not in body
    assert "% of run" in body
    assert "41.7%" in body  # 5 of 12 NOT_MCP_UNVERIFIED


def test_drill_state_tfoot_percentage_total_is_the_rows_own_arithmetic_sum(conn):
    # D60 reverses D35's own decision (#5) to omit the tfoot's percentage
    # cell outright: the mockup (mockup.html:464) gives the tfoot a real
    # '% of run' total, and an empty cell there is exactly the gap D60
    # exists to close. The cell must be the ARITHMETIC sum of the body
    # rows' own rounded percentages, not a hardcoded "100%" - on
    # analysis_snapshot_2 (three states, each rounds to 33.3%) that sum is
    # 99.9, not 100.0, so a renderer that prints a tidier "100.0%" here
    # would pass an equality check against itself but fail this one.
    body = runs.render_drilldown_body(conn, "analysis_snapshot_2")
    tfoot = body[body.index("<tfoot>"):body.index("</tfoot>")]
    assert "Total" in tfoot
    assert "99.9%" in tfoot
    assert "100.0%" not in tfoot
    assert "100%" not in tfoot


def test_drill_state_tfoot_percentage_total_is_100_when_rows_round_cleanly(conn):
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    tfoot = body[body.index("<tfoot>"):body.index("</tfoot>")]
    assert "100.0%" in tfoot


def test_drilldown_body_renders_absent_code_commit_honestly(conn):
    body = runs.render_drilldown_body(conn, "analysis_snapshot_d11_legacy")
    assert "ABSENT" in body


def test_drilldown_body_further_states_row_present_when_states_exceed_top_n(conn):
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    assert "further states" in body


def test_drilldown_body_heading_names_the_finding_with_its_number(conn):
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    heading = re.search(r"<h3>(.*?)</h3>", body).group(1)
    assert any(ch.isdigit() for ch in heading)
    assert "The state partition for" not in heading


def test_drilldown_body_card_sql_reproduces_its_rows_via_d05(conn, db_path):
    card = derivations.drill_state_distribution(conn, "analysis_snapshot")
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    sql_blocks = [html.unescape(s) for s in re.findall(r"<pre>(.*?)</pre>", body, re.DOTALL)]
    assert card.sql in sql_blocks
    result = sql.run_sql(card.sql, db_path=db_path)
    assert result.columns == card.columns
    assert list(result.rows) == list(card.rows)


def test_drilldown_body_shows_a_followup_link(conn):
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    assert '<div class="followups">' in body


def test_drilldown_followup_links_carry_their_own_snapshot(conn):
    # D77: cards.followups_html used to build every href as
    # /drill?q=...&sql=... with no snapshot, so a link scraped from one
    # run's drilldown silently opened whatever run /drill falls back to
    # (the latest) instead of the run the question and its SQL are about.
    body = runs.render_drilldown_body(conn, "analysis_snapshot_2")
    hrefs = re.findall(r'href="(/drill\?q=[^"]*)"', body)
    assert hrefs
    for href in hrefs:
        assert "snapshot=analysis_snapshot_2" in href, href


def test_drill_followups_are_real_questions_not_a_top_state_template_over_http(db_path):
    # D65: analysis/runs.py used to render
    # "Why does MCP_OPEN dominate <snapshot>?" and "Which sources contributed
    # the most MCP_OPEN targets in the <arm> arm?" - both a `{top_state}`
    # substitution, neither the cross-arm comparison nor the source count
    # mockup.html's own approved follow-ups name. analysis_snapshot_2's top
    # state is MCP_OPEN (registry arm, 33.3%) with a second loaded arm
    # (shodan, 100.0%) to contrast against - exactly the case a bare
    # `{top_state}` template can satisfy without naming either arm or
    # computing a rate, so this asserts on the RENDERED BYTES over HTTP that
    # both figures are actually present.
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        assert status == 200
        followups_html = re.search(
            r'<div class="followups">.*?</div></div>', body, re.DOTALL
        ).group(0)
        links = re.findall(r"<a[^>]*>(.*?)</a>", followups_html, re.DOTALL)
        assert len(links) == 2

        arm_question = links[0]
        assert "registry" in arm_question and "shodan" in arm_question, arm_question
        assert "open rate" in arm_question, arm_question
        assert re.search(r"\d+(\.\d+)?%", arm_question), arm_question

        source_question = links[1]
        assert "analysis_snapshot_2" in source_question, source_question
        assert re.search(r"\b\d+\b", source_question), source_question
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_source_followup_is_seeded_with_a_query_that_actually_has_a_source_column(db_path):
    # D82: this followup ("Which of the N sources ... contributed the most
    # ...?") used to share the state-partition card's own SQL
    # (drill_state_distribution: state/targets/pct/meaning) - no source
    # column at all, so the question it names can't be answered by
    # re-running it. analysis_snapshot_2's top state (MCP_OPEN) is fed by
    # exactly one real source, 'registry:official'.
    from urllib.parse import unquote_plus

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    match = re.search(r'href="[^"]*sql=([^"&]+)[^"]*"[^>]*>Which of the \d+ sources? feeding', body)
    assert match, "the drill source followup link is missing"
    seeded_sql = unquote_plus(match.group(1))
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "source" in result.columns
    assert list(result.rows) == [("registry:official", 1)]


def test_drill_source_followup_names_n_distinct_sources_not_families(tmp_path):
    # D105: the previous SQL grouped by `derive._FAMILY_EXPR` (the part of
    # `sources[].source` before its first ':'), so a snapshot whose sources
    # are all "registry:*" collapsed to one row ('registry') even though the
    # question above the link, seeded from the `provenance` source_count
    # rows, says "the 2 sources". This fixture has two real sources sharing
    # one family (registry:official, registry:pulsemcp), both feeding the
    # top state - the link's own SQL must return both, by full name, not one
    # collapsed family row.
    fixture = os.path.join(HERE, "fixtures", "analysis_snapshot_d105_multi_source")
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(fixture, db_path)

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_d105_multi_source")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    match = re.search(
        r'href="[^"]*sql=([^"&]+)[^"]*"[^>]*>Which of the (\d+) sources? feeding', body
    )
    assert match, "the drill source followup link is missing"
    from urllib.parse import unquote_plus

    seeded_sql = unquote_plus(match.group(1))
    n = int(match.group(2))
    assert n == 2
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "source" in result.columns
    assert len(result.rows) == n
    assert {row[0] for row in result.rows} == {"registry:official", "registry:pulsemcp"}


def test_drill_source_followup_keeps_a_zero_contribution_source(tmp_path):
    # D105 (reopened): grouping by the full source string still drops a
    # source outright when it seeded targets but none of them won the top
    # state - on the real census, registry:smithery seeded 233 targets with
    # zero MCP_OPEN among them, so a plain GROUP BY over MCP_OPEN hits
    # returns 7 rows while the question above the link says "the 8 sources".
    # This fixture has three real sources, one (registry:smithery) that
    # seeds a target landing in NOT_MCP_UNVERIFIED, not the top state
    # (MCP_OPEN) - the seeded SQL must still return all 3, with the
    # zero-contribution source's own row reading 0, not absent.
    fixture = os.path.join(HERE, "fixtures", "analysis_snapshot_d105_zero_contribution")
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(fixture, db_path)

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_d105_zero_contribution")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    match = re.search(
        r'href="[^"]*sql=([^"&]+)[^"]*"[^>]*>Which of the (\d+) sources? feeding', body
    )
    assert match, "the drill source followup link is missing"
    from urllib.parse import unquote_plus

    seeded_sql = unquote_plus(match.group(1))
    n = int(match.group(2))
    assert n == 3, "the question must still name all 3 real sources"
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "source" in result.columns
    assert len(result.rows) == n, (
        "the seeded SQL must return one row per source named in the "
        "question, including the one that contributed none"
    )
    by_source = dict(result.rows)
    assert by_source == {
        "registry:official": 1,
        "registry:pulsemcp": 1,
        "registry:smithery": 0,
    }


# --- server wiring -------------------------------------------------------------

def _running_server(db_path):
    import threading
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _get(srv, path):
    import http.client
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def test_runs_route_renders_the_overlap_matrix(db_path):
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/runs")
        assert status == 200
        assert "appear in more than one run" in body
        assert 'id="runs"' in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_defaults_to_the_latest_snapshot_and_keeps_the_chat_form(db_path):
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill")
        assert status == 200
        assert 'id="chat-form"' in body
        assert "code_commit" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_honors_an_explicit_snapshot_query_param(db_path):
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        assert "analysis_snapshot_2" in body
        assert "% of run" in body
    finally:
        srv.shutdown()
        srv.server_close()


def _drill_state_table_html(body, snapshot):
    anchor = f'id="drill-state-{snapshot}"'
    start = body.index(anchor)
    table_start = body.index("<table>", start)
    table_end = body.index("</table>", table_start) + len("</table>")
    return body[table_start:table_end]


def test_drill_route_state_partition_has_four_columns_over_http(db_path):
    # D60: mockup.html:456 gives the drill state partition four columns -
    # State / Targets / % of run / Meaning - checked over the real HTTP
    # route (not a function return value) on two different snapshots so a
    # fixture-specific accident can't stand in for the general shape.
    srv = _running_server(db_path)
    try:
        for snapshot in ("analysis_snapshot", "analysis_snapshot_2"):
            _, body = _get(srv, f"/drill?snapshot={snapshot}")
            table = _drill_state_table_html(body, snapshot)
            thead = re.search(r"<thead>(.*?)</thead>", table, re.DOTALL).group(1)
            headers = re.findall(r"<th[^>]*>(.*?)</th>", thead)
            assert headers == ["State", "Targets", "% of run", "Meaning"]
            tbody = re.search(r"<tbody>(.*?)</tbody>", table, re.DOTALL).group(1)
            rows = re.findall(r"<tr>(.*?)</tr>", tbody, re.DOTALL)
            assert rows
            for row in rows:
                assert len(re.findall(r"<td[^>]*>", row)) == 4
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_tfoot_percentage_total_over_http(db_path):
    # D60: the tfoot's '% of run' total is the arithmetic sum of the body
    # rows' own rendered percentages - analysis_snapshot_2's three states
    # each round to 33.3%, summing to 99.9, never a hardcoded 100%.
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        table = _drill_state_table_html(body, "analysis_snapshot_2")
        tfoot = re.search(r"<tfoot>(.*?)</tfoot>", table, re.DOTALL).group(0)
        assert "99.9%" in tfoot
        assert "100%" not in tfoot
    finally:
        srv.shutdown()
        srv.server_close()


class _AncestorTagsAtText(html.parser.HTMLParser):
    """Walks the parsed DOM and records, for every text node containing
    `needle`, the stack of enclosing tag names at that point - used by D88's
    test to prove the rounding-explanation sentence is not a descendant of
    any <details>, without relying on string offsets that a reordering of
    the surrounding markup could fool."""

    _VOID = {"br", "hr", "img", "input", "meta", "link"}

    def __init__(self, needle):
        super().__init__()
        self._needle = needle
        self._stack = []
        self.hits = []

    def handle_starttag(self, tag, attrs):
        if tag not in self._VOID:
            self._stack.append(tag)

    def handle_endtag(self, tag):
        if tag in self._stack:
            while self._stack and self._stack[-1] != tag:
                self._stack.pop()
            if self._stack:
                self._stack.pop()

    def handle_data(self, data):
        if self._needle in data:
            self.hits.append(list(self._stack))


def test_drill_route_rounding_note_sits_outside_any_details_over_http(db_path):
    # D88: this sentence used to be passed as `details_note`, which
    # cards.render_card puts INSIDE the collapsed "show the query"
    # <details> - a reader saw the honest-but-odd 100.1%-style total with
    # no explanation beside it unless they opened the SQL. It must now be a
    # sibling of the table, never a descendant of any <details>.
    needle = "The % column sums to"
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        parser = _AncestorTagsAtText(needle)
        parser.feed(body)
        assert parser.hits, "the rounding sentence did not render at all"
        for ancestors in parser.hits:
            assert "details" not in ancestors, (
                f"rounding note is nested inside <details>: {ancestors}"
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_rounding_note_absent_when_percentages_sum_cleanly_over_http(db_path):
    # D88 AC2: the note must stay conditional - analysis_snapshot's rows sum
    # to exactly 100.0%, so the fix cannot be an unconditional note.
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot")
        assert "The % column sums to" not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_collapsed_states_row_carries_its_own_expansion_cue_over_http(db_path):
    # D60: the mockup's collapsed "N further states" row carries a cue in
    # its OWN Meaning cell ("expand for the full partition") that the
    # <details> below it can in fact be opened - checked on that row's own
    # cells, not merely somewhere on the page.
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot")
        table = _drill_state_table_html(body, "analysis_snapshot")
        tbody = re.search(r"<tbody>(.*?)</tbody>", table, re.DOTALL).group(1)
        rows = re.findall(r"<tr>(.*?)</tr>", tbody, re.DOTALL)
        collapsed_row = next(r for r in rows if "further states" in r)
        assert "expand for the full partition" in collapsed_row
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_with_a_bogus_snapshot_says_so_and_falls_back(db_path):
    # D46: this used to render "No run selected" with no indication that
    # "bogus" was ever rejected - the same silent-typo failure targets.py's
    # own page/page_size/paas_zone params were already fixed against.
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=bogus")
        assert status == 200
        assert "bogus" in body
        assert "isn&#x27;t a loaded run" in html.unescape(body) or "isn't a loaded run" in html.unescape(body)
        assert "No run selected" not in body  # falls back to the latest, not to nothing
    finally:
        srv.shutdown()
        srv.server_close()


def test_resolve_snapshot_falls_back_silently_when_none_requested(conn):
    snapshot, note = runs.resolve_snapshot(conn, None)
    assert note is None
    assert snapshot == runs.latest_snapshot(conn)


def test_resolve_snapshot_accepts_a_loaded_run_silently(conn):
    snapshot, note = runs.resolve_snapshot(conn, "analysis_snapshot_2")
    assert (snapshot, note) == ("analysis_snapshot_2", None)


# --- D23: one grain per run - header, matrix, funnel and drill partition agree ---

_DRILL_HEADER_COUNT_RE = re.compile(r"([\d,]+) targets")
_DRILL_TFOOT_TOTAL_RE = re.compile(r"<tfoot>.*?<td[^>]*>Total</td>\s*<td[^>]*>([\d,]+)</td>", re.DOTALL)


def test_header_count_and_drill_partition_total_agree_for_every_loaded_run(conn, db_path):
    # The defect this story fixes: three of four real runs printed a header
    # count that contradicted the partition total directly beneath it
    # (18085 vs 18092, ...). D43: the original version of this test asserted
    # the two counts equal on FUNCTION RETURN VALUES, then called
    # render_drilldown_body a second time with no assertion at all - a
    # PartitionMismatch inside cards.render_card would have failed it, but
    # two DIFFERENT correct-looking numbers rendered side by side never
    # would have. Parse both numbers out of the actual rendered bytes served
    # over HTTP instead, for every run this test DB loads - not just the one
    # that happened to agree before the fix.
    srv = _running_server(db_path)
    try:
        for run in runs.list_runs(conn):
            status, body = _get(srv, f"/drill?snapshot={run['snapshot']}")
            assert status == 200
            header_match = _DRILL_HEADER_COUNT_RE.search(body)
            tfoot_match = _DRILL_TFOOT_TOTAL_RE.search(body)
            assert header_match, f"{run['snapshot']}: no header target count found in rendered bytes"
            assert tfoot_match, f"{run['snapshot']}: no tfoot Total row found in rendered bytes"
            header_count = int(header_match.group(1).replace(",", ""))
            tfoot_total = int(tfoot_match.group(1).replace(",", ""))
            assert header_count == tfoot_total == run["targets"], run["snapshot"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_followup_links_stay_on_their_own_run_over_http(conn, db_path):
    # D77 acceptance criteria, verified against rendered bytes over HTTP: for
    # every loaded run S, every /drill?q= follow-up link scraped from
    # GET /drill?snapshot=S must, when fetched, land back on a document whose
    # <h2> names S and whose run-picker <option> for S carries `selected` -
    # never on whatever run /drill falls back to when no snapshot is given
    # (the latest). A card added later that forgets to thread `snapshot`
    # through would produce a link this loop finds and fails on.
    srv = _running_server(db_path)
    try:
        for run in runs.list_runs(conn):
            snapshot = run["snapshot"]
            _, body = _get(srv, f"/drill?snapshot={snapshot}")
            hrefs = re.findall(r'href="(/drill\?q=[^"]*)"', body)
            assert hrefs, f"{snapshot}: no /drill?q= follow-up links found"
            for href in hrefs:
                _, followup_body = _get(srv, href)
                assert f"<h2>{html.escape(snapshot)} " in followup_body, (snapshot, href)
                assert f'value="{html.escape(snapshot)}" selected' in followup_body, (snapshot, href)
    finally:
        srv.shutdown()
        srv.server_close()


def test_seedless_state_rows_named_with_their_count_in_rendered_output(orphan_conn):
    counts, total = runs.seedless_state_rows(orphan_conn)
    assert counts == {"analysis_snapshot_d23_orphan": 1}
    assert total == 1

    body = runs.render_runs_body(orphan_conn)
    assert "1 of these targets have no matching" in body or "1 of these" in body
    assert "analysis_snapshot_d23_orphan: 1" in body


def test_header_targets_for_orphan_run_includes_the_seedless_row(orphan_conn):
    rows = {r["snapshot"]: r for r in runs.list_runs(orphan_conn)}
    # 2 seed rows + 1 seed-less state row = 3, at the state grain.
    assert rows["analysis_snapshot_d23_orphan"]["targets"] == 3
    body = runs.render_drilldown_body(orphan_conn, "analysis_snapshot_d23_orphan")
    assert "3 targets" in body


def test_overlap_caveat_names_a_low_or_zero_shared_cell_as_by_construction(conn):
    body = runs.render_runs_body(conn)
    assert "by construction" in body
    assert "not a gap this census failed to measure" in body


def test_injected_header_partition_mismatch_fails_the_render(conn):
    # A future drift between the header's own count and the drill card's
    # rows must raise, naming the offending card, instead of silently
    # rendering two different totals on one page.
    from analysis import cards
    with pytest.raises(cards.PartitionMismatch):
        runs._drill_state_card_html(runs._drill_state_card_data(conn, "analysis_snapshot", run_total=999999))


# --- D52: grain declarations that the same screen contradicted --------------

FIXTURE_SEEDLESS_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d52_seedless_a")
FIXTURE_SEEDLESS_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d52_seedless_b")
FIXTURE_MIXED_PORTS = os.path.join(HERE, "fixtures", "analysis_snapshot_d52_grain")


def test_overlap_card_sentence_does_not_overclaim_a_single_grain(conn):
    # D52 (1): the previous wording ("Every count on this screen ... is the
    # same state-grain count", full stop) was contradicted six lines later
    # by each run's own funnel printing a SECOND, different-grain figure
    # ("N in the deduplicated union") whenever a target it saw was lost to
    # dedup elsewhere. Force that case (reusing D23's own seed-less
    # mechanism: a state row with no matching seed row is, by construction,
    # absent from the deduplicated union) and check the sentence names what
    # it actually covers instead of claiming everything on the page shares
    # one grain.
    conn.execute(
        "INSERT INTO state (target_id, host, port, arm, snapshot) "
        "VALUES ('extra.example:443','extra.example',443,'censys+shodan','analysis_snapshot')"
    )
    body = runs.render_runs_body(conn)
    assert (
        "Every count on this screen — this matrix, each run's funnel, "
        "the drilldown partition — is the same"
    ) not in body
    assert "deduplicated-union contribution" in body
    assert "in the deduplicated union" in body


def test_state_rate_by_arm_reads_the_state_grain_not_the_dedup_union(conn):
    # D52 (2): /drill declares its cross-arm contrast "Counted at the state
    # grain", but the function backing it read `inventory_derived` (the
    # deduplicated union) instead - invisible whenever an arm's union figure
    # happened to equal its state-grain figure, and wrong whenever it
    # didn't. Add a seed-less MCP_OPEN row (no matching seed row, so it is
    # absent from inventory_derived by construction) and check the by-arm
    # rate moves - proof this reads `state`, not the union, which does not
    # move at all.
    before = {arm: (n, t) for arm, n, t, _ in runs._state_rate_by_arm(conn, "MCP_OPEN")}
    conn.execute(
        "INSERT INTO state (target_id, host, port, arm, snapshot, mcp_state) "
        "VALUES ('extra.example:443','extra.example',443,'registry','analysis_snapshot_2','MCP_OPEN')"
    )
    after = {arm: (n, t) for arm, n, t, _ in runs._state_rate_by_arm(conn, "MCP_OPEN")}
    n_before, t_before = before["registry"]
    n_after, t_after = after["registry"]
    assert (n_after, t_after) == (n_before + 1, t_before + 1)

    dedup_n, dedup_t = conn.execute(
        "SELECT sum(CASE WHEN mcp_state='MCP_OPEN' THEN 1 ELSE 0 END), count(*) "
        "FROM inventory_derived WHERE arm='registry'"
    ).fetchone()
    assert (dedup_n, dedup_t) != (n_after, t_after)


def test_seedless_caveat_names_the_grain_of_every_figure(tmp_path):
    # D52 (4): the previous wording ("accounts for 14 of them" / "the
    # remaining 2") let "of them" and "remaining" read as fractions of
    # `total` (the per-observation row count), where 19-14 is 5, not 2 -
    # `corrupted`/`unexplained` are actually counted over `distinct_count`
    # (distinct host:port pairs). This fixture pair reproduces that exact
    # shape at testable scale: total=3, distinct=2, corrupted=1, unexplained=1.
    db_path = str(tmp_path / "d52_seedless.sqlite")
    load.load_snapshot(FIXTURE_SEEDLESS_A, db_path)
    load.load_snapshot(FIXTURE_SEEDLESS_B, db_path)
    conn = sqlite3.connect(db_path)
    try:
        rec = derivations.seedless_state_reconciliation(conn)
        assert (rec["total"], rec["distinct_count"]) == (3, 2)
        assert len(rec["corrupted"]) == 1 and len(rec["unexplained"]) == 1

        body = runs._seedless_caveat_html(conn)
        assert "3 of these targets have no matching" in body
        assert "2 distinct host:port pairs" in body
        assert "Of the 2 distinct pairs, an upstream capture defect accounts for 1" in body
        assert "The remaining 1 of those 2 distinct pairs" in body
        # The old, ambiguous wording must not survive alongside the new one.
        assert "accounts for 1 of them" not in body
    finally:
        conn.close()


def test_dark_field_disagreement_host_grain_not_row_grain(tmp_path):
    # D52 (3): `dark_field_disagreement`'s "disagreement" bucket used to
    # compare resolution_status vs host_dark_reason ROW BY ROW (per
    # host,port), while the two totals it's compared against are declared
    # at the HOST grain (count(DISTINCT host) WHERE <condition>, an "any
    # port" existential). A host with one port agreeing dark on both fields
    # and a second port disagreeing was wrongly counted as a disagreeing
    # HOST even though its own host-grain aggregate agrees on both -
    # `mixed-ports.example` in this fixture is exactly that host.
    db_path = str(tmp_path / "d52_grain.sqlite")
    load.load_snapshot(FIXTURE_MIXED_PORTS, db_path)
    conn = sqlite3.connect(db_path)
    try:
        disagreement = funnel.field_disagreement_stage(conn)
    finally:
        conn.close()
    # status-only-dark.example and field-only-dark.example genuinely
    # disagree at the host grain; mixed-ports.example does not (both its
    # fields say "dark" once either port is considered), so it must NOT be
    # counted here even though its own :8443 row disagrees with its own
    # :443 row.
    assert disagreement["disagreement"]["hostnames"] == 2


# --- D66: the drill heading's subject must match its own denominator --------

_ARM_SUBJECT_RE = re.compile(r"The [\w+.-]+ arm found ([\d,]+) [\w ]+ — ([\d.]+)% of")
_RUN_SUBJECT_RE = re.compile(r"The ([\w.+-]+) run found ([\d,]+) [\w ]+ — ([\d.]+)% of")


def test_drill_heading_grain_matches_its_own_stated_subject(conn):
    # D66: on the real census, /drill?snapshot=2026-08-17-censys-web-delta-12740
    # rendered "The censys_web arm found 6,080 ... 47.7% of everything it
    # probed" - a sentence whose SUBJECT is the arm but whose numbers
    # (6,080 / 12,742) are that ONE snapshot's own state rows; the arm's
    # real rate, summed over every loaded snapshot of censys_web, is
    # 12,208/39,980 = 30.5%. The bug was invisible on the registry arm only
    # because that arm has exactly one loaded run, so run-scoped and
    # arm-scoped numbers coincide by accident.
    #
    # Reproduced here at testable scale: add a SECOND snapshot to the SAME
    # arm as the fixture's own "analysis_snapshot" ('censys+shodan', which
    # already has 12 rows / top state NOT_MCP_UNVERIFIED at 5). The new
    # run's own top state (MCP_OPEN, 6 of 8 rows = 75.0%) is very different
    # from that arm's pooled rate (2+6=8 of 12+8=20 = 40.0%) - a heading
    # that named "arm" while printing the run's 75.0% would be exactly
    # today's real-census defect; the fix must print the RUN's own
    # arithmetic under a "run" subject instead.
    same_arm_rows = [
        ("d66-open-1.example:443", "d66-open-1.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "MCP_OPEN"),
        ("d66-open-2.example:443", "d66-open-2.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "MCP_OPEN"),
        ("d66-open-3.example:443", "d66-open-3.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "MCP_OPEN"),
        ("d66-open-4.example:443", "d66-open-4.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "MCP_OPEN"),
        ("d66-open-5.example:443", "d66-open-5.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "MCP_OPEN"),
        ("d66-open-6.example:443", "d66-open-6.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "MCP_OPEN"),
        ("d66-not-1.example:443", "d66-not-1.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "NOT_MCP_UNVERIFIED"),
        ("d66-not-2.example:443", "d66-not-2.example", 443, "censys+shodan",
         "analysis_snapshot_d66", "NOT_MCP_UNVERIFIED"),
    ]
    conn.executemany(
        "INSERT INTO state (target_id, host, port, arm, snapshot, mcp_state) "
        "VALUES (?,?,?,?,?,?)",
        same_arm_rows,
    )
    conn.commit()

    run_total = 8  # this new snapshot's own row count
    body = runs.render_drilldown_body(conn, "analysis_snapshot_d66")
    heading = re.search(r"<h3>(.*?)</h3>", body).group(1)

    arm_match = _ARM_SUBJECT_RE.search(heading)
    run_match = _RUN_SUBJECT_RE.search(heading)
    assert arm_match or run_match, heading

    if arm_match:
        # Subject names the arm: the percentage must be the arm's OWN rate,
        # pooled across every snapshot carrying that arm label - never one
        # run's rate wearing the arm's name. This branch is what the D66
        # defect looked like (arm subject, run-scoped 75.0% masquerading as
        # the arm's real 40.0%) - it must fail here if it ever regresses.
        n, total = conn.execute(
            "SELECT sum(CASE WHEN mcp_state='MCP_OPEN' THEN 1 ELSE 0 END), count(*) "
            "FROM state WHERE arm='censys+shodan'"
        ).fetchone()
        expected_pct = round(100 * n / total, 1)
        assert float(arm_match.group(2)) == expected_pct
    else:
        # Subject names the run (the fix that shipped): the percentage must
        # be THIS snapshot's own rate.
        assert run_match.group(1) == "analysis_snapshot_d66"
        n, total = conn.execute(
            "SELECT sum(CASE WHEN mcp_state='MCP_OPEN' THEN 1 ELSE 0 END), count(*) "
            "FROM state WHERE snapshot='analysis_snapshot_d66'"
        ).fetchone()
        assert total == run_total
        expected_pct = round(100 * n / total, 1)
        assert float(run_match.group(3)) == expected_pct


def test_drill_heading_grain_is_trivially_consistent_on_a_single_run_arm(conn):
    # The registry arm (analysis_snapshot_2) has exactly one loaded
    # snapshot, so run-scoped and arm-scoped numbers coincide - this is the
    # case that let the D66 defect hide. Confirms the fix does not regress
    # the single-run case: whichever subject the heading uses, the printed
    # percentage is correct either way, because the two populations are
    # identical here.
    body = runs.render_drilldown_body(conn, "analysis_snapshot_2")
    heading = re.search(r"<h3>(.*?)</h3>", body).group(1)
    assert "analysis_snapshot_2 run found" in heading


def test_drill_heading_contrast_clause_names_both_grains(conn):
    # D66 requirement: "The comparison clause must put both sides at the
    # same grain, and say which grain that is." The cross-arm contrast
    # sentence must say the OTHER arm's rate is at the state grain, across
    # however many runs are loaded under that arm, and this run's rate is
    # scoped to one run - not just "overall" vs "here", which names no
    # grain at all.
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    if "For comparison" in body:
        assert "at the state grain across" in body
        assert "in this one run" in body


# --- D94: the drill follow-up must compare two ARM-grain rates, not a run's
# rate wearing the arm's name ------------------------------------------------

def test_drill_followup_reproduces_the_reported_d94_defect_shape_and_no_longer_shows_it(conn):
    # D94 (real census): drilling into 2026-08-16-censys-web-27228 printed
    # "Why is the censys_web arm's no-evidence rate (42.5%) so much higher
    # than the censys+shodan arm's (11.7%)?" - 42.5% is that ONE run's own
    # rate (11,580/27,238); the censys_web ARM's real rate, pooled across
    # its two loaded runs (08-16 web + 08-17 delta), is 31.6%. Invisible
    # whenever the drilled-into arm happens to have exactly one loaded run -
    # the same blind spot D66 hit on the heading.
    #
    # Reproduced at testable scale: give the fixture's own "analysis_snapshot"
    # arm ('censys+shodan', 12 rows, top state NOT_MCP_UNVERIFIED at 5/12 =
    # 41.7%) a SECOND loaded run, all MCP_OPEN, so the arm's pooled
    # NOT_MCP_UNVERIFIED rate (5/20 = 25.0%) diverges sharply from
    # analysis_snapshot's own run rate (41.7%) - drilling into the ORIGINAL,
    # unchanged snapshot must show the pooled 25.0%, never the run-scoped
    # 41.7%, as "the censys+shodan arm's" rate.
    extra_run_rows = [
        (f"d94-open-{i}.example:443", f"d94-open-{i}.example", 443,
         "censys+shodan", "analysis_snapshot_d94", "MCP_OPEN")
        for i in range(8)
    ]
    conn.executemany(
        "INSERT INTO state (target_id, host, port, arm, snapshot, mcp_state) "
        "VALUES (?,?,?,?,?,?)",
        extra_run_rows,
    )
    conn.commit()

    pooled_n, pooled_total = conn.execute(
        "SELECT sum(CASE WHEN mcp_state='NOT_MCP_UNVERIFIED' THEN 1 ELSE 0 END), "
        "count(*) FROM state WHERE arm='censys+shodan'"
    ).fetchone()
    pooled_pct = round(100 * pooled_n / pooled_total, 1)
    assert (pooled_n, pooled_total, pooled_pct) == (5, 20, 25.0)

    run_n, run_total = conn.execute(
        "SELECT sum(CASE WHEN mcp_state='NOT_MCP_UNVERIFIED' THEN 1 ELSE 0 END), "
        "count(*) FROM state WHERE snapshot='analysis_snapshot'"
    ).fetchone()
    run_pct = round(100 * run_n / run_total, 1)
    assert (run_n, run_total, run_pct) == (5, 12, 41.7)

    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    followups_html = re.search(
        r'<div class="followups">.*?</div></div>', body, re.DOTALL
    ).group(0)
    arm_question = re.findall(r"<a[^>]*>(.*?)</a>", followups_html, re.DOTALL)[0]

    # The defect shape: the run's own 41.7% attributed to "the censys+shodan
    # arm's" rate. Must be gone.
    assert "41.7%" not in arm_question, arm_question
    # The fix: the arm's real, pooled rate.
    assert "25.0%" in arm_question, arm_question
    assert "censys+shodan" in arm_question


def test_drill_followup_percentages_are_arm_grain_for_every_loaded_snapshot(conn):
    # AC1/AC2: re-derive both sides of the follow-up straight from the DB,
    # for every loaded snapshot, and assert the rendered question against
    # that re-derivation rather than a hardcoded literal - on these fixtures
    # every arm has exactly one loaded run, so run-grain and arm-grain
    # coincide by construction (the case that let D65's version hide the
    # defect), and the test still passes because it checks the SAME
    # arm-grain query the fix now uses, not a value that happens to match.
    for snapshot in ("analysis_snapshot", "analysis_snapshot_2", "analysis_snapshot_d11_legacy"):
        arm = conn.execute(
            "SELECT arm FROM state WHERE snapshot=? LIMIT 1", (snapshot,)
        ).fetchone()[0]
        top_state = conn.execute(
            "SELECT mcp_state FROM state WHERE snapshot=? "
            "GROUP BY mcp_state ORDER BY count(*) DESC, mcp_state LIMIT 1",
            (snapshot,),
        ).fetchone()[0]
        own_n, own_total = conn.execute(
            "SELECT sum(CASE WHEN mcp_state=? THEN 1 ELSE 0 END), count(*) "
            "FROM state WHERE arm=?",
            (top_state, arm),
        ).fetchone()
        own_pct = round(100 * own_n / own_total, 1) if own_total else 0.0

        body = runs.render_drilldown_body(conn, snapshot)
        followups_html = re.search(
            r'<div class="followups">.*?</div></div>', body, re.DOTALL
        ).group(0)
        arm_question = re.findall(r"<a[^>]*>(.*?)</a>", followups_html, re.DOTALL)[0]
        if "arm's" not in arm_question:
            continue  # no other arm loaded to contrast against yet
        assert f"{own_pct}%" in arm_question, (snapshot, arm_question)


def test_pooled_percentage_guard_still_rejects_a_fake_arm_in_the_possessive_rate_shape():
    # D94 needed `extra_allowed_patterns` for "(41.7%) ... the shodan arm's
    # (0.0%)" because it never matched `_PER_ARM_PCT_RE`'s "N% of the ARM
    # arm" shape - a bare exemption admitting ANY number for ANY loaded arm,
    # including a run-scoped rate wearing an arm's name (the defect the
    # guard exists to catch). That bare exemption is gone.
    #
    # D111 rephrased the follow-up itself into this exact possessive shape
    # ("the ARM arm's RATE (N%)", second mention eliding the rate noun,
    # mockup.html's own register) - so `_PER_ARM_PCT_RE` was widened to
    # recognise it, keyed on the SAME possessor the guard already validates
    # against `loaded_arms` for the "N% of the ARM arm" shape. Proven here:
    # a made-up arm name in this shape still is not given a free pass - the
    # widening validates the name, it does not blanket-exempt the shape.
    fake_arm_shape = (
        "<p>Why is the censys+shodan arm's no-evidence rate (41.7%) so much "
        "higher than the not_a_loaded_arm arm's (0.0%)?</p>"
    )
    with pytest.raises(funnel.FunnelPooledPercentageError):
        funnel._assert_no_pooled_percentage(
            fake_arm_shape, loaded_arms={"censys+shodan"}
        )


def test_pooled_percentage_guard_accepts_the_possessive_rate_shape_when_both_arms_are_loaded():
    # Companion to the fake-arm test above: the SAME shape, with both arm
    # names genuinely loaded, must NOT raise - this is exactly what the
    # drill card's own D111 follow-up now renders on every real request, so
    # if the guard didn't accept it the render path itself would 500.
    real_arm_shape = (
        "<p>Why is the censys+shodan arm's no-evidence rate (41.7%) so much "
        "higher than the shodan arm's (0.0%)?</p>"
    )
    funnel._assert_no_pooled_percentage(
        real_arm_shape, loaded_arms={"censys+shodan", "shodan"}
    )


def test_drill_followup_exemption_pattern_for_the_old_shape_is_gone_from_source():
    # Belt-and-braces: the exemption regex itself (not just its effect) must
    # be gone from runs.py, not merely unreached by the current phrasing -
    # an unreachable exemption left in place would be a landmine for the
    # next person who reintroduces the old shape.
    import inspect

    source = inspect.getsource(runs)
    assert "so much (?:higher than|lower than|the same as)" not in source


# --- D111: the follow-up's grammar - "N% of the ARM's rate" fixed to the
# mockup's own possessive-then-parenthesised register --------------------

def test_drill_arm_followup_uses_the_mockups_possessive_register_over_http(db_path):
    # AC1: names each arm followed by its own arm-grain rate in parentheses,
    # the rate noun appears once per arm rather than twice, and no
    # percentage is rendered as a quantity "of" a rate. Checked against the
    # real bytes served over HTTP, over every loaded snapshot that actually
    # renders a cross-arm follow-up (some drill into an arm with nothing
    # else loaded to contrast against, and get the "no other arm loaded"
    # follow-up instead - skipped, same as the pre-existing arm-grain test
    # above).
    srv = _running_server(db_path)
    try:
        for snapshot in ("analysis_snapshot", "analysis_snapshot_2", "analysis_snapshot_d11_legacy"):
            status, body = _get(srv, f"/drill?snapshot={snapshot}")
            assert status == 200, body
            followups_html = re.search(
                r'<div class="followups">.*?</div></div>', body, re.DOTALL
            ).group(0)
            arm_question = re.findall(r"<a[^>]*>(.*?)</a>", followups_html, re.DOTALL)[0]
            arm_question = html.unescape(arm_question)
            if "arm's" not in arm_question:
                continue  # no other arm loaded to contrast against yet
            # The ungrammatical shape ("31.6% of the X arm's RATE") is gone.
            assert not re.search(r"[\d.]+% of the [\w+]+ arm's", arm_question), arm_question
            # The rate noun (e.g. "no-evidence rate") appears exactly once -
            # the second arm's mention elides it, per the mockup.
            m = re.search(r"the [\w+]+ arm's ([a-z][a-z -]+) \([\d.]+%\)", arm_question)
            assert m, arm_question
            rate_noun = m.group(1)
            assert arm_question.count(rate_noun) == 1, arm_question
            # Both figures are still present, each in its own parentheses.
            assert len(re.findall(r"\([\d.]+%\)", arm_question)) == 2, arm_question
    finally:
        srv.shutdown()
        srv.server_close()


# --- D71: the pooled-percentage guard must run on /drill and /runs too, and
# a contrast clause naming an arm with more than one loaded run must
# disclose the run count and the grain ---------------------------------------

FIXTURE_D71_SHODAN2 = os.path.join(HERE, "fixtures", "analysis_snapshot_d71_shodan2")


def test_pooled_percentage_guard_rejects_the_pre_d71_drill_phrasing():
    # Reproduces the actual pre-fix defect verbatim: a named arm's rate
    # stated as "sees STATE at N% overall across its own loaded snapshots" -
    # a real per-arm rate, correctly loaded_arms-vetted, but in a shape
    # `_PER_ARM_PCT_RE` never recognises (only "N% of the ARM arm" is
    # stripped). This must keep failing even though "censys_web" IS a
    # loaded arm - the SHAPE is the defect, not the arm name, so the fix
    # cannot be "delete the sentence from one page".
    page = (
        "<p>the censys_web arm sees MCP_OPEN at 10.7% overall across its "
        "own loaded snapshots, against 30.5% in this one run.</p>"
    )
    with pytest.raises(funnel.FunnelPooledPercentageError):
        funnel._assert_no_pooled_percentage(page, loaded_arms={"censys_web"})


def _load_d71_pool_db(tmp_path):
    path = str(tmp_path / "census_d71.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B, FIXTURE_LEGACY, FIXTURE_D71_SHODAN2):
        load.load_snapshot(fixture, path)
    return sqlite3.connect(path)


def test_drill_contrast_clause_discloses_pooling_when_the_contrast_arm_has_two_runs(tmp_path):
    # analysis_snapshot_d71_shodan2 shares the 'shodan' arm with
    # analysis_snapshot_d11_legacy (both single-target, both MCP_OPEN) -
    # pooling that arm to 2 loaded runs / 2 probe targets. Drilling into
    # analysis_snapshot_2 (registry, top state MCP_OPEN, 33.3%) still picks
    # 'shodan' as the contrast arm (its 100.0% pooled rate diverges from
    # 33.3% far more than censys+shodan's 16.7%) - now a REAL weighted
    # average across two near-disjoint runs, which must say so rather than
    # reading as one run's own rate.
    c = _load_d71_pool_db(tmp_path)
    try:
        n_runs, total = c.execute(
            "SELECT count(DISTINCT snapshot), count(*) FROM state WHERE arm='shodan'"
        ).fetchone()
        assert (n_runs, total) == (2, 2)
        body = runs.render_drilldown_body(c, "analysis_snapshot_2")
        assert "For comparison" in body
        assert (
            f"at the state grain across {n_runs} loaded runs ({total} probe targets)"
            in body
        )
    finally:
        c.close()


def test_drill_and_runs_pages_run_the_funnel_pooled_percentage_guard_for_every_loaded_snapshot(tmp_path):
    # D71 requirement: "Run the funnel's own pooled-percentage guard on the
    # /runs and /drill bodies too, with loaded_arms supplied." Proven by
    # actually rendering every route for every loaded snapshot in the pooled
    # DB - the one combination where the pre-fix phrasing would have raised -
    # and confirming no FunnelPooledPercentageError escapes: the guard ran,
    # and the current phrasing satisfies it, across the whole loaded set.
    c = _load_d71_pool_db(tmp_path)
    try:
        runs.render_runs_body(c)  # must not raise
        for snapshot in (
            "analysis_snapshot", "analysis_snapshot_2",
            "analysis_snapshot_d11_legacy", "analysis_snapshot_d71_shodan2",
        ):
            runs.render_drilldown_body(c, snapshot)  # must not raise
    finally:
        c.close()


def test_drill_and_runs_routes_disclose_pooling_over_real_http_for_every_loaded_snapshot(tmp_path):
    # Round-2 fix for the VERIFIED_FAIL: the two tests above prove the guard
    # via a direct function-return-value call (render_runs_body /
    # render_drilldown_body), which the story's own requirements explicitly
    # forbid as sufficient ("VERIFY AGAINST THE RENDERED BYTES over HTTP,
    # not a function return value"). This spins up a real server.make_server
    # over the same pooled DB (shodan arm spans 2 loaded runs) and GETs
    # /runs plus /drill?snapshot=<each loaded snapshot> for real, confirming
    # every route renders 200 over HTTP with the pre-fix pooled phrasing
    # ("overall across its own loaded snapshots") absent from the response
    # bytes, and the contrast clause's disclosure present on the one
    # drilldown (analysis_snapshot_2) that actually picks the pooled arm.
    db_path = str(tmp_path / "census_d71_http.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B, FIXTURE_LEGACY, FIXTURE_D71_SHODAN2):
        load.load_snapshot(fixture, db_path)
    c = sqlite3.connect(db_path)
    try:
        n_runs, total = c.execute(
            "SELECT count(DISTINCT snapshot), count(*) FROM state WHERE arm='shodan'"
        ).fetchone()
        assert (n_runs, total) == (2, 2)
    finally:
        c.close()

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/runs")
        assert status == 200, body
        assert "overall across its own loaded snapshots" not in body

        for snapshot in (
            "analysis_snapshot", "analysis_snapshot_2",
            "analysis_snapshot_d11_legacy", "analysis_snapshot_d71_shodan2",
        ):
            status, body = _get(srv, f"/drill?snapshot={snapshot}")
            assert status == 200, f"{snapshot}: {body[:2000]}"
            assert "overall across its own loaded snapshots" not in body

        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        assert status == 200
        assert (
            f"at the state grain across {n_runs} loaded runs ({total} probe targets)"
            in body
        )
    finally:
        srv.shutdown()
        srv.server_close()


# --- D69: a "servers" headline must count hosts, not probe targets ----------

def test_drill_heading_server_noun_counts_distinct_hosts_not_probe_targets(conn):
    # D69: the real census showed this diverge as far as 1.9x (delta arm,
    # MCP_AUTH_PROTECTED, 6,080 targets vs 3,421 hosts) because one host can
    # serve MCP on more than one port and `state` is a probe-target table
    # (one row per host:port). Reproduced at testable scale: three hosts,
    # each probed on TWO ports, all MCP_OPEN - 6 probe-target rows over only
    # 3 distinct hosts - plus one NOT_MCP_UNVERIFIED row so MCP_OPEN is the
    # run's dominant (top) state. Before the fix, `_drill_state_card_html`
    # printed `top_count` (6, the target-grain row count) next to the noun
    # "open MCP servers"; the fix must print 3 (count(DISTINCT host))
    # instead, since a "server" is a host, not a probe target.
    rows = [
        (f"d69-host-{h}.example:{p}", f"d69-host-{h}.example", p,
         "censys+shodan", "analysis_snapshot_d69", "MCP_OPEN")
        for h in (1, 2, 3) for p in (443, 8443)
    ] + [
        ("d69-not.example:443", "d69-not.example", 443,
         "censys+shodan", "analysis_snapshot_d69", "NOT_MCP_UNVERIFIED"),
    ]
    conn.executemany(
        "INSERT INTO state (target_id, host, port, arm, snapshot, mcp_state) "
        "VALUES (?,?,?,?,?,?)",
        rows,
    )
    conn.commit()

    target_count = 6  # probe-target grain: 3 hosts x 2 ports
    host_count = 3  # host grain: count(DISTINCT host)
    run_total = 7  # + the one NOT_MCP_UNVERIFIED row

    body = runs.render_drilldown_body(conn, "analysis_snapshot_d69")
    heading = re.search(r"<h3>(.*?)</h3>", body).group(1)

    assert "open MCP servers" in heading
    match = re.search(r"found ([\d,]+) open MCP servers", heading)
    assert match, heading
    printed = int(match.group(1).replace(",", ""))
    # This is the assertion that fails against the pre-fix code: the old
    # renderer printed `target_count` (6) here, equal to the probe-target
    # row count, not the host count this noun actually names.
    assert printed == host_count
    assert printed != target_count

    # D86: the percentage must be at the SAME grain as the count it sits
    # beside - host grain here, since the heading's own count (3) is
    # count(DISTINCT host), not the probe-target/state-grain count (6) the
    # run header above the card and the partition table below it use. Before
    # D86, this line printed the run's target-grain rate (6/7 = 85.7%) next
    # to a host-grain count of 3, a pair consistent with neither reading.
    host_total = 4  # 3 open hosts + the 1 NOT_MCP_UNVERIFIED host
    expected_pct = round(100 * host_count / host_total, 1)
    assert f"{expected_pct}% of every host it probed" in heading
    # And run_total/target_count (the OTHER, target-grain pair) must not
    # appear as this heading's own percentage - proving the fix didn't just
    # relabel the old target-grain number.
    stale_pct = round(100 * target_count / run_total, 1)
    assert stale_pct != expected_pct
    assert f"{stale_pct}% of everything it probed" not in heading

    # The mismatch between the two grains is named on the page, next to the
    # numbers, not left for a reader to notice on their own.
    assert f"{host_count} distinct hosts (host grain)" in body
    assert f"{target_count} probe targets (probe-target grain)" in body


def test_drill_heading_server_noun_coincides_with_host_count_when_no_multi_port_hosts(conn):
    # The registry arm's own MCP_OPEN state (analysis_snapshot_2) has one
    # target per host, so the D69 fix must be invisible there: the fixture
    # data this project already ships is the "no fixture can satisfy a
    # broken fix by accident" check the story's AC2 asks for on the
    # positive side - host count and target count coincide, and no grain
    # note should be printed for a run where nothing actually diverges.
    body = runs.render_drilldown_body(conn, "analysis_snapshot_2")
    assert "open MCP servers" in body
    assert "host grain" not in body


# --- D86: the drill heading's count and percentage must share one grain -----

_DRILL_HEADING_RE = re.compile(
    r"The ([\w.+-]+) run found ([\d,]+) ([\w ]+) — ([\d.]+)% of (everything|every host) it probed"
)


def _heading_state(conn, snapshot):
    return conn.execute(
        "SELECT mcp_state, count(*) AS n FROM state WHERE snapshot=? "
        "GROUP BY mcp_state ORDER BY n DESC, mcp_state LIMIT 1",
        (snapshot,),
    ).fetchone()[0]


def test_drill_heading_count_and_percentage_share_one_grain_for_every_loaded_snapshot(conn):
    # D86: D69 rewrote a "servers" heading's COUNT to host grain but left the
    # PERCENTAGE beside it at target (probe-target) grain - the two numbers
    # in one clause read as neither reading's own true rate. This re-derives
    # both grains independently from the DB for every loaded snapshot's own
    # dominant state and checks the printed pair against EACH OTHER (the
    # count implies a grain; the percentage must be that grain's own rate),
    # never against a hardcoded constant - so it can't be satisfied by
    # picking one fixture's coincidental numbers.
    for snapshot, in conn.execute("SELECT DISTINCT snapshot FROM state").fetchall():
        top_state = _heading_state(conn, snapshot)
        body = runs.render_drilldown_body(conn, snapshot)
        heading = re.search(r"<h3>(.*?)</h3>", body).group(1)
        match = _DRILL_HEADING_RE.search(heading)
        assert match, heading
        printed_run, printed_count, _noun, printed_pct, scope = match.groups()
        assert printed_run == snapshot
        printed_count = int(printed_count.replace(",", ""))
        printed_pct = float(printed_pct)

        if scope == "every host":
            count, total = conn.execute(
                "SELECT count(DISTINCT CASE WHEN mcp_state=? THEN host END), "
                "count(DISTINCT host) FROM state WHERE snapshot=?",
                (top_state, snapshot),
            ).fetchone()
        else:
            count, total = conn.execute(
                "SELECT sum(CASE WHEN mcp_state=? THEN 1 ELSE 0 END), count(*) "
                "FROM state WHERE snapshot=?",
                (top_state, snapshot),
            ).fetchone()
        assert printed_count == count, (snapshot, scope)
        assert printed_pct == (round(100 * count / total, 1) if total else 0.0), (snapshot, scope)


def test_drill_route_reproduces_the_reported_d86_defect_shape_and_no_longer_shows_it(tmp_path):
    # The exact shape D86 was filed against: a "servers" noun (host-grain
    # count) whose fixture reproduces D69's own multi-port-host setup, hit
    # over real HTTP. Before the fix this printed a target-grain percentage
    # (6/7 = 85.7%) beside the host-grain count (3) - consistent with
    # neither reading. Now it must print the host-grain rate (3/4 = 75.0%),
    # and the stale target-grain number must not appear as this clause's own
    # percentage.
    db_path = str(tmp_path / "census_d86.sqlite")
    load.load_snapshot(FIXTURE_A, db_path)
    conn = sqlite3.connect(db_path)
    rows = [
        (f"d86-host-{h}.example:{p}", f"d86-host-{h}.example", p,
         "censys+shodan", "analysis_snapshot_d86", "MCP_OPEN")
        for h in (1, 2, 3) for p in (443, 8443)
    ] + [
        ("d86-not.example:443", "d86-not.example", 443,
         "censys+shodan", "analysis_snapshot_d86", "NOT_MCP_UNVERIFIED"),
    ]
    conn.executemany(
        "INSERT INTO state (target_id, host, port, arm, snapshot, mcp_state) "
        "VALUES (?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    conn.close()

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_d86")
        assert status == 200
        heading = re.search(r"<h3>(.*?)</h3>", body).group(1)
        assert "found 3 open MCP servers — 75.0% of every host it probed" in heading
        assert "85.7%" not in heading
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_server_headline_counts_hosts_over_http(db_path):
    # Same defect, checked against the rendered bytes over a real HTTP
    # request rather than a function return value (D69's own requirement:
    # "VERIFY AGAINST THE RENDERED BYTES over HTTP").
    conn = sqlite3.connect(db_path)
    rows = [
        (f"d69-host-{h}.example:{p}", f"d69-host-{h}.example", p,
         "censys+shodan", "analysis_snapshot_d69", "MCP_OPEN")
        for h in (1, 2, 3) for p in (443, 8443)
    ] + [
        ("d69-not.example:443", "d69-not.example", 443,
         "censys+shodan", "analysis_snapshot_d69", "NOT_MCP_UNVERIFIED"),
    ]
    conn.executemany(
        "INSERT INTO state (target_id, host, port, arm, snapshot, mcp_state) "
        "VALUES (?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    conn.close()

    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot_d69")
        heading = re.search(r"<h3>(.*?)</h3>", body).group(1)
        match = re.search(r"found ([\d,]+) open MCP servers", heading)
        assert match, heading
        assert int(match.group(1).replace(",", "")) == 3  # host grain, not 6 probe targets
        assert "distinct hosts (host grain)" in body
    finally:
        srv.shutdown()
        srv.server_close()


def _further_states_table_html(body):
    # The "N further states" <details> table sits after the parent partition
    # table, inside a <details> whose <summary> names it - located by that
    # text rather than by position, so it can't accidentally grab the
    # parent table instead.
    marker = re.search(r"<summary>show all \d+ further states</summary>", body)
    assert marker, "no 'further states' details block rendered"
    table_start = body.index("<table>", marker.end())
    table_end = body.index("</table>", table_start) + len("</table>")
    return body[table_start:table_end]


def test_drill_expansion_table_matches_parent_partition_table_shape_over_http(db_path):
    # D89: the parent partition table (D60) has four headers -
    # State / Targets / % of run / Meaning - and renders its state cell as
    # plain `class="mono"` text. The <details> table holding the SAME
    # partition's remaining rows used to keep the pre-D60 three-header shape,
    # with the meaning folded back into the state cell as `<code>` + a
    # `.gloss` span. Both tables are read from the SAME response so neither
    # side can be hardcoded.
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill?snapshot=analysis_snapshot")
        parent = _drill_state_table_html(body, "analysis_snapshot")
        expansion = _further_states_table_html(body)

        parent_thead = re.search(r"<thead>(.*?)</thead>", parent, re.DOTALL).group(1)
        parent_headers = re.findall(r"<th[^>]*>(.*?)</th>", parent_thead)
        expansion_thead = re.search(r"<thead>(.*?)</thead>", expansion, re.DOTALL).group(1)
        expansion_headers = re.findall(r"<th[^>]*>(.*?)</th>", expansion_thead)
        assert expansion_headers == parent_headers == ["State", "Targets", "% of run", "Meaning"]

        parent_tbody = re.search(r"<tbody>(.*?)</tbody>", parent, re.DOTALL).group(1)
        parent_rows = re.findall(r"<tr>(.*?)</tr>", parent_tbody, re.DOTALL)
        expansion_tbody = re.search(r"<tbody>(.*?)</tbody>", expansion, re.DOTALL).group(1)
        expansion_rows = re.findall(r"<tr>(.*?)</tr>", expansion_tbody, re.DOTALL)
        assert parent_rows and expansion_rows
        parent_cell_counts = {len(re.findall(r"<td[^>]*>", row)) for row in parent_rows}
        expansion_cell_counts = {len(re.findall(r"<td[^>]*>", row)) for row in expansion_rows}
        assert parent_cell_counts == expansion_cell_counts == {4}

        # Same enum markup: the state cell is a bare `class="mono"` <td>,
        # never a `<code>` + `.gloss` span like the pre-D89 shape.
        for row in expansion_rows:
            first_td = re.search(r"<td[^>]*>(.*?)</td>", row, re.DOTALL)
            assert 'class="mono"' in row.split("</td>")[0]
            assert "<code>" not in first_td.group(1)
            assert "gloss" not in first_td.group(1)
    finally:
        srv.shutdown()
        srv.server_close()


# --- D100: every /drill follow-up must be seeded with SQL that can actually
# answer its own question, at the grain its own noun names ------------------

def test_drill_arm_followup_is_seeded_with_a_query_that_reproduces_its_own_percentages(db_path):
    # analysis_snapshot_2's top state is MCP_OPEN (registry arm, 33.3%), with
    # 'shodan' loaded as the contrast arm - the same pair D65/D94 exercise.
    # Before D100 this question stayed on the card's own single-snapshot
    # `card.sql` (drill_state_distribution), which has no arm column and
    # cannot reproduce either percentage the question quotes. The seeded SQL
    # must return both, grouped by arm.
    from urllib.parse import unquote_plus

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/drill?snapshot=analysis_snapshot_2")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    followups_html = re.search(r'<div class="followups">.*?</div></div>', body, re.DOTALL).group(0)
    match = re.search(r'href="([^"]*)"[^>]*>([^<]*arm&#x27;s[^<]*)</a>', followups_html)
    assert match, followups_html
    href, question = match.group(1), html.unescape(match.group(2))
    literals = re.findall(r"\d+\.\d+", question)
    assert literals, question

    qs = href.split("?", 1)[1]
    sql_param = re.search(r"sql=([^&]*)", qs).group(1)
    seeded_sql = unquote_plus(sql_param)

    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert {"arm", "n", "total", "pct"} <= set(result.columns)
    rendered_pcts = {str(v) for _arm, _n, _total, v in result.rows}
    for literal in literals:
        assert literal in rendered_pcts, (literal, result.rows)


def test_drill_source_followup_uses_distinct_host_count_when_noun_is_servers(db_path):
    # D100/D69: the source breakdown's default aggregate was count(target_id)
    # regardless of the noun the question names - wrong grain whenever the
    # noun is a "servers" noun (analysis_snapshot_2's top state, MCP_OPEN,
    # is one). The seeded SQL must switch to a distinct-host count and name
    # the column 'hosts', matching the convention the paas-zone card's own
    # per-source breakdown already uses (D106).
    seeded_sql = runs._source_breakdown_sql("analysis_snapshot_2", "MCP_OPEN", host_grain=True)
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "hosts" in result.columns
    assert "targets" not in result.columns


def test_drill_source_followup_keeps_target_count_when_noun_is_not_servers(db_path):
    # The non-"servers" nouns (e.g. NOT_MCP_UNVERIFIED's "targets that
    # answered with no MCP evidence") must keep the pre-D100 target-grain
    # column - this story narrows the fix to the servers noun, it does not
    # change every other state's followup.
    seeded_sql = runs._source_breakdown_sql("analysis_snapshot_2", "MCP_OPEN", host_grain=False)
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "targets" in result.columns
    assert "hosts" not in result.columns


def test_evidence_tier_high_evidence_misses_followup_is_seeded_with_the_path_distribution_query(tmp_path):
    # D100: analysis/funnel.py's evidence-tier card asks "was the endpoint
    # path among the paths we probed?" while seeding it with `card.sql`
    # (evidence_tier_by_target - description/tier/targets, no path column) -
    # unanswerable by re-running it, even though the card computes the real
    # path-distribution query two lines above for its own caveat text.
    # analysis_snapshot_d50_residue_paths (D50's own fixture) is a cohort
    # with real high-tier evidence, so the caveat/followup branch fires.
    from urllib.parse import unquote_plus

    path = os.path.join(HERE, "fixtures", "analysis_snapshot_d50_residue_paths")
    db_path = str(tmp_path / "census_d100_evidence.sqlite")
    load.load_snapshot(path, db_path)
    conn_ = sqlite3.connect(db_path)
    try:
        distribution_card = derivations.residue_path_count_distribution(conn_)
        high_targets = sum(
            row[-1] for row in derivations.evidence_tier_by_target(conn_).rows if row[-2] == "high"
        )
        assert high_targets  # fixture must actually exercise this branch
        body = funnel.render_body(conn_)
    finally:
        conn_.close()

    match = re.search(r'href="([^"]*)"[^>]*>[^<]*high-evidence misses[^<]*</a>', body)
    assert match, "the high-evidence-misses followup link is missing"
    qs = html.unescape(match.group(1)).split("?", 1)[1]
    seeded_sql = unquote_plus(re.search(r"sql=([^&]*)", qs).group(1))
    assert seeded_sql == distribution_card.sql

    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "paths_probed" in result.columns


# --- RV13: build_*_payload/render_*_payload split -----------------------------

def test_render_runs_body_is_render_runs_payload_of_build_runs_payload(conn):
    # AC2: the page is byte-for-byte the same via the RV13 split -
    # render_runs_body IS the composition, not merely equivalent to it.
    payload_ = runs.build_runs_payload(conn)
    assert runs.render_runs_payload(payload_) == runs.render_runs_body(conn)


def test_render_runs_payload_needs_no_connection_at_all(conn):
    payload_ = runs.build_runs_payload(conn)
    expected = runs.render_runs_body(conn)
    conn.close()
    assert runs.render_runs_payload(payload_) == expected


def test_build_runs_payload_overlap_matches_the_direct_query(conn):
    payload_ = runs.build_runs_payload(conn)
    snapshots, matrix = runs.overlap_matrix(conn)
    multi, total = runs.multi_run_share(conn)
    assert payload_["overlap"]["snapshots"] == snapshots
    assert payload_["overlap"]["matrix"] == matrix
    assert payload_["overlap"]["multi"] == multi
    assert payload_["overlap"]["total"] == total


def test_build_runs_payload_per_run_matches_per_run_bands(conn):
    payload_ = runs.build_runs_payload(conn)
    for run_data in payload_["per_run"]:
        confidence, access, total = runs.per_run_bands(conn, run_data["run"]["snapshot"])
        assert run_data["confidence"] == confidence
        assert run_data["access"] == access
        assert run_data["total"] == total


def test_render_drilldown_body_is_render_drilldown_payload_of_build_drilldown_payload(conn):
    payload_ = runs.build_drilldown_payload(conn, "analysis_snapshot")
    assert runs.render_drilldown_payload(payload_, "analysis_snapshot") == \
        runs.render_drilldown_body(conn, "analysis_snapshot")


def test_render_drilldown_payload_needs_no_connection_at_all(conn):
    payload_ = runs.build_drilldown_payload(conn, "analysis_snapshot")
    expected = runs.render_drilldown_body(conn, "analysis_snapshot")
    conn.close()
    assert runs.render_drilldown_payload(payload_, "analysis_snapshot") == expected


def test_build_drilldown_payload_run_is_none_for_an_unknown_snapshot(conn):
    payload_ = runs.build_drilldown_payload(conn, "not-a-real-snapshot")
    assert payload_["run"] is None
    assert runs.render_drilldown_payload(payload_, "not-a-real-snapshot") == \
        runs.render_drilldown_body(conn, "not-a-real-snapshot")


def test_build_drilldown_payload_card_data_matches_the_direct_query(conn):
    payload_ = runs.build_drilldown_payload(conn, "analysis_snapshot")
    run = next(r for r in runs.list_runs(conn) if r["snapshot"] == "analysis_snapshot")
    card_data = runs._drill_state_card_data(conn, "analysis_snapshot", run["targets"])
    assert payload_["card_data"]["heading"] == card_data["heading"]
    assert payload_["card_data"]["meaning"] == card_data["meaning"]
    assert payload_["run"] == run
