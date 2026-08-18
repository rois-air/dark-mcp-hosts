"""D12: the comparability-gated cross-run diff (mockup.html #runs, second
card). Fully offline: every fixture is committed under tests/fixtures/.
"""
import os
import sqlite3

import pytest

from analysis import diff, load, runs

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
    assert "3 targets changed state" in html
    assert "only 1 of them are comparable" in html
    assert "PROBE_DID_NOT_LAND" in html
    assert "NO_SHARED_PATH" in html
    assert "1111111111111111111111111111111111111111" in html
    assert "2222222222222222222222222222222222222222" in html
    assert "candidate for real change" in html


def test_render_diff_card_names_absent_commit_when_missing(conn):
    html = diff.render_diff_card_html(conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    assert "ABSENT" in html


def test_render_diff_cards_html_skips_pairs_with_no_shared_targets(conn):
    html = diff.render_diff_cards_html(conn)
    # exactly one pair shares targets in this fixture set
    assert html.count("targets changed state") == 1


def test_render_runs_body_includes_the_diff_card(conn):
    body = runs.render_runs_body(conn)
    assert "targets changed state" in body
    assert "candidate for real change" in body
