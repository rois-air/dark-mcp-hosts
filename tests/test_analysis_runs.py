"""D11: the Runs screen (overlap matrix + per-run funnels) and the
single-run drilldown route (mockup.html #runs / #drill).

Fully offline: every fixture is committed under tests/fixtures/. No network,
no live DB, no `claude` subprocess.
"""
import html
import os
import re
import sqlite3

import pytest

from analysis import derivations, load, runs, server, sql

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_2")
FIXTURE_LEGACY = os.path.join(HERE, "fixtures", "analysis_snapshot_d11_legacy")
FIXTURE_ORPHAN = os.path.join(HERE, "fixtures", "analysis_snapshot_d23_orphan")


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
    html = runs._per_run_funnel_html(conn, overcounted)
    assert "not a partition" in html
    assert "summing to 16" in html
    assert "against 12 targets" in html


def test_source_breakdown_absent_case_is_unchanged(conn):
    run = next(r for r in runs.list_runs(conn) if r["snapshot"] == "analysis_snapshot_d11_legacy")
    html = runs._per_run_funnel_html(conn, run)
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


def test_drill_state_tfoot_carries_no_hardcoded_percentage_total(conn):
    # D35: the mockup's own sketch hardcodes a tfoot "100%" that doesn't even
    # match its own rounded per-row percentages (they sum to 99.9, not
    # 100.0). This renderer omits a percentage-total cell entirely rather
    # than print a literal that can drift from what the rows actually sum
    # to - one of the two options D35 itself offers ("compute... or omit").
    body = runs.render_drilldown_body(conn, "analysis_snapshot")
    tfoot = body[body.index("<tfoot>"):body.index("</tfoot>")]
    assert "%" not in tfoot
    assert "Total" in tfoot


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
        runs._drill_state_card_html(conn, "analysis_snapshot", run_total=999999)
