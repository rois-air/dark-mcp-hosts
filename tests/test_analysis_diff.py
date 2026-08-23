"""D12: the comparability-gated cross-run diff (mockup.html #runs, second
card). Fully offline: every fixture is committed under tests/fixtures/.
"""
import html
import os
import re
import sqlite3

import pytest

from analysis import diff, load, runs, sql

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d12_a")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d12_b")
FIXTURE_DISJOINT = os.path.join(HERE, "fixtures", "analysis_snapshot_2")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B, FIXTURE_DISJOINT):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def conn(db_path):
    c = sqlite3.connect(db_path)
    yield c
    c.close()


def _diff(conn):
    return diff.state_diff(conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")


# --- state_diff: the three buckets --------------------------------------------

def test_comparable_pair_with_shared_path_and_http_both_appears_in_changed(conn):
    result = _diff(conn)
    changed_ids = {r["target_id"] for r in result["changed"]}
    assert "changed-comparable.example:443" in changed_ids
    row = next(r for r in result["changed"] if r["target_id"] == "changed-comparable.example:443")
    assert row["state_a"] == "NOT_MCP_UNVERIFIED"
    assert row["state_b"] == "MCP_AUTH_PROTECTED"


def test_pair_where_one_run_never_reached_http_is_probe_did_not_land(conn):
    result = _diff(conn)
    row = next(
        r for r in result["not_comparable"]
        if r["target_id"] == "changed-notland.example:443"
    )
    assert row["reason"] == diff.PROBE_DID_NOT_LAND


def test_pair_with_disjoint_probed_paths_is_no_shared_path(conn):
    result = _diff(conn)
    row = next(
        r for r in result["not_comparable"]
        if r["target_id"] == "changed-nopath.example:443"
    )
    assert row["reason"] == diff.NO_SHARED_PATH


def test_unchanged_state_target_is_excluded_entirely(conn):
    result = _diff(conn)
    all_ids = {r["target_id"] for r in result["changed"] + result["not_comparable"]}
    assert "unchanged.example:443" not in all_ids


def test_buckets_sum_to_targets_present_in_both_runs_with_differing_state(conn):
    result = _diff(conn)
    assert len(result["changed"]) + len(result["not_comparable"]) == 3
    assert len(result["changed"]) == 1
    assert len(result["not_comparable"]) == 2


def test_disjoint_snapshot_pair_has_no_shared_targets_and_no_diff_card(conn):
    # analysis_snapshot_2 shares nothing with either D12 fixture - not a
    # candidate pair at all, and no card should be produced for it.
    pairs = diff.snapshot_pairs_with_shared_targets(conn)
    assert ("analysis_snapshot_2", "analysis_snapshot_d12_a") not in pairs
    assert ("analysis_snapshot_2", "analysis_snapshot_d12_b") not in pairs
    assert ("analysis_snapshot_d12_a", "analysis_snapshot_d12_b") in pairs


# --- rendering ----------------------------------------------------------------

def test_render_diff_card_names_both_buckets_and_reasons(conn):
    html = diff.render_diff_card_html(
        conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b",
        "1111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222",
    )
    assert "3 targets show a different mcp_state" in html
    assert "only 1 of them are comparable" in html
    assert "PROBE_DID_NOT_LAND" in html
    assert "NO_SHARED_PATH" in html
    # D36: a full 40-char commit is unreadable next to the mockup's 7-char form.
    assert "1111111" in html
    assert "1111111111111111111111111111111111111111" not in html
    assert "2222222" in html
    assert "2222222222222222222222222222222222222222" not in html


def test_heading_never_asserts_that_all_state_differing_targets_changed(conn):
    # D35: the heading states that mcp_state DIFFERS and that a subset is
    # comparable - it must never claim the full count "changed state",
    # which is exactly the claim the comparability gate exists to withhold
    # for the 2 non-comparable targets in this fixture pair.
    html = diff.render_diff_card_html(conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    heading = html[html.index("<h3>"):html.index("</h3>")]
    assert "changed state" not in heading
    assert "show a different mcp_state" in heading
    assert "candidate for real change" in html


def test_render_diff_card_names_absent_commit_when_missing(conn):
    html = diff.render_diff_card_html(conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    assert "ABSENT" in html


# --- D104: the "show the query" block must be runnable and reproduce the numbers ---

def test_diff_card_query_has_no_bind_placeholder(conn, db_path):
    html_out = diff.render_diff_card_html(
        conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b", "aaa", "bbb"
    )
    q = html.unescape(re.search(r"<pre>(.*?)</pre>", html_out, re.S).group(1))
    assert "?" not in q
    sql.run_sql(q, db_path=db_path)  # must not raise


def test_diff_card_query_reproduces_its_own_bucket_counts(conn, db_path):
    html_out = diff.render_diff_card_html(
        conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b", "aaa", "bbb"
    )
    q = html.unescape(re.search(r"<pre>(.*?)</pre>", html_out, re.S).group(1))
    result = sql.run_sql(q, db_path=db_path)
    counts = dict(result.rows)
    assert counts == {"CHANGED_COMPARABLE": 1, "PROBE_DID_NOT_LAND": 1, "NO_SHARED_PATH": 1}


def test_two_diff_cards_with_different_numbers_render_different_queries(conn, db_path):
    # A pair-agnostic query block could not possibly satisfy both cards at
    # once - guard against ever going back to one shared constant.
    q_ab = diff._diff_bucket_sql_for("analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    q_ba = diff._diff_bucket_sql_for("analysis_snapshot_d12_b", "analysis_snapshot_d12_a")
    assert q_ab != q_ba


def test_zero_diff_card_query_also_has_no_bind_placeholder_and_runs(db_path):
    # FIXTURE_DISJOINT ("analysis_snapshot_2") shares nothing with the D12
    # pair, but the zero-card query must still be self-contained and runnable.
    html_out = diff._zero_diff_card_html("analysis_snapshot_d12_a", "analysis_snapshot_2")
    q = html.unescape(re.search(r"<pre>(.*?)</pre>", html_out, re.S).group(1))
    assert "?" not in q
    sql.run_sql(q, db_path=db_path)  # must not raise, even though the pair shares nothing


def test_render_diff_cards_html_skips_pairs_with_no_shared_targets(conn):
    html = diff.render_diff_cards_html(conn)
    # exactly one pair shares targets in this fixture set
    assert html.count("targets show a different mcp_state") == 1


def test_render_runs_body_includes_the_diff_card(conn):
    body = runs.render_runs_body(conn)
    assert "targets show a different mcp_state" in body
    assert "candidate for real change" in body


# --- D50: no byte-level claim about a file this layer never reads -------------

def test_diff_card_never_asserts_byte_identity_of_the_classifier(conn):
    # D50: the prior caveat said "The classifier (s3_classify.py) is
    # byte-identical across every loaded run" - a claim the census contains
    # no evidence for (provenance carries 5 per-snapshot artefact checksums,
    # no source-file hash) - while naming four DIFFERENT code_commits in
    # the very same sentence. Replaced with what the census DOES support:
    # a code_commit per snapshot, and a difference may be classifier,
    # prober, or the world.
    html = diff.render_diff_card_html(
        conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b",
        "1111111111111111111111111111111111111111",
        "2222222222222222222222222222222222222222",
    )
    assert "byte-identical" not in html
    assert "code_commit" in html
    assert "classifier change, a prober" in html


def test_diff_module_docstring_never_asserts_byte_identity_either():
    # The same false claim also lived in diff.py's own module docstring,
    # not just the rendered caveat - both had to be swept (D50 requirement
    # 4: sweep every remaining prose assertion about pipeline internals).
    assert "byte-identical" not in diff.__doc__


# --- D32: the per-snapshot path lookup is memoised across one render --------

class _CountingConnection(sqlite3.Connection):
    def execute(self, sql, params=()):
        # D44: HTTP_PATHS_SQL is now a template (`{placeholders}` filled in
        # per call with however many target_ids are missing from the cache),
        # so no single call's SQL text equals the raw constant any more -
        # match on the fixed prefix instead.
        if sql.startswith("SELECT DISTINCT target_id, path FROM captures"):
            self.http_paths_calls.append(params)
        return super().execute(sql, params)


def _build_three_way_conn():
    """Three snapshots (A, B, C) that all pairwise-share one state-differing,
    HTTP-comparable target - so render_diff_cards_html diffs all 3 pairs and,
    ungated, would re-scan `captures` twice per pair (6 scans). Built with
    raw DDL rather than load.load_snapshot: diff.py only ever touches
    `state`/`captures`/`seed`/`provenance`, so this is the minimal schema
    that exercises the caching fix without a full snapshot fixture."""
    conn = sqlite3.connect(":memory:", factory=_CountingConnection)
    conn.http_paths_calls = []
    conn.execute(
        "CREATE TABLE state (target_id TEXT, host TEXT, port INTEGER, "
        "snapshot TEXT, mcp_state TEXT, liveness TEXT)"
    )
    conn.execute("CREATE TABLE captures (target_id TEXT, path TEXT, snapshot TEXT, layer_reached TEXT)")
    conn.execute("CREATE TABLE seed (target_id TEXT, snapshot TEXT)")
    conn.execute("CREATE TABLE provenance (snapshot TEXT, kind TEXT, key TEXT, value TEXT)")
    states = {"s1": "MCP_OPEN", "s2": "MCP_AUTH_PROTECTED", "s3": "NOT_MCP_UNVERIFIED"}
    for snapshot, mcp_state in states.items():
        conn.execute(
            "INSERT INTO state VALUES ('t1:443', 't1.example', 443, ?, ?, 'HTTP_OK')",
            (snapshot, mcp_state),
        )
        conn.execute(
            "INSERT INTO captures VALUES ('t1:443', '/mcp', ?, 'http')", (snapshot,)
        )
        conn.execute("INSERT INTO seed VALUES ('t1:443', ?)", (snapshot,))
    conn.commit()
    return conn


def test_render_diff_cards_html_calls_the_path_lookup_once_per_snapshot():
    conn = _build_three_way_conn()
    try:
        html_out = diff.render_diff_cards_html(conn)
    finally:
        conn.close()
    assert html_out.count("targets show a different mcp_state") == 3  # all 3 pairs are comparable/changed
    snapshots_queried = [p[0] for p in conn.http_paths_calls]
    assert len(conn.http_paths_calls) == 3  # once per snapshot, not once per pair (would be 6)
    assert sorted(snapshots_queried) == ["s1", "s2", "s3"]


def test_state_diff_called_directly_still_defaults_to_its_own_fresh_cache(conn):
    # A caller diffing a single pair on its own (no shared path_cache) must
    # see identical behaviour to before this story - the cache is additive.
    result_1 = diff.state_diff(conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    result_2 = diff.state_diff(conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    assert result_1 == result_2


# --- D44: the path lookup is bounded by the diff, not by the snapshot -------

def _build_conn_with_noise(noise_count):
    """One real state-differing, HTTP-comparable target (t1:443) plus
    `noise_count` UNCHANGED targets that share no state difference at all -
    each carrying its own HTTP-layer capture row. A pre-D44 full-snapshot
    scan would read 1 + noise_count capture rows to answer this diff; the
    bounded fetch must read exactly 1 (t1:443's own path), regardless of
    how large noise_count is."""
    conn = sqlite3.connect(":memory:", factory=_CountingConnection)
    conn.http_paths_calls = []
    conn.execute(
        "CREATE TABLE state (target_id TEXT, host TEXT, port INTEGER, "
        "snapshot TEXT, mcp_state TEXT, liveness TEXT)"
    )
    conn.execute("CREATE TABLE captures (target_id TEXT, path TEXT, snapshot TEXT, layer_reached TEXT)")
    conn.execute("CREATE TABLE seed (target_id TEXT, snapshot TEXT)")
    conn.execute("CREATE TABLE provenance (snapshot TEXT, kind TEXT, key TEXT, value TEXT)")
    for snapshot, mcp_state in (("s1", "MCP_OPEN"), ("s2", "MCP_AUTH_PROTECTED")):
        conn.execute(
            "INSERT INTO state VALUES ('t1:443', 't1.example', 443, ?, ?, 'HTTP_OK')",
            (snapshot, mcp_state),
        )
        conn.execute("INSERT INTO captures VALUES ('t1:443', '/mcp', ?, 'http')", (snapshot,))
        for i in range(noise_count):
            target_id = f"noise{i}:443"
            conn.execute(
                "INSERT INTO state VALUES (?, ?, 443, ?, 'NOT_MCP_UNVERIFIED', 'HTTP_OK')",
                (target_id, f"noise{i}.example", snapshot),
            )
            conn.execute("INSERT INTO captures VALUES (?, '/noise', ?, 'http')", (target_id, snapshot))
    conn.commit()
    return conn


def test_path_fetch_is_bounded_by_the_diff_result_not_the_snapshot_size():
    conn = _build_conn_with_noise(noise_count=500)
    try:
        result = diff.state_diff(conn, "s1", "s2")
    finally:
        conn.close()
    assert len(result["changed"]) == 1  # only t1:443 differs; the 500 noise targets are unchanged
    total_rows_fetched = sum(len(params) - 1 for params in conn.http_paths_calls)  # -1 for the snapshot arg
    assert total_rows_fetched == 2  # one target_id (t1:443) fetched per snapshot, never the 500 noise ones
    fetched_target_ids = {t for params in conn.http_paths_calls for t in params[1:]}
    assert fetched_target_ids == {"t1:443"}
