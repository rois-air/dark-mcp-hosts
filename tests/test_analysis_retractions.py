"""D13: retracted-verdict treatment (mockup.html #runs, third card). Fully
offline: watch fixtures under tests/fixtures/watch_retraction/, census
fixtures reused from D12 under tests/fixtures/analysis_snapshot_d12_*.
"""
import os
import sqlite3

import pytest

from analysis import diff, load, retractions, watch_reader

HERE = os.path.dirname(__file__)
WATCH_DIR = os.path.join(HERE, "fixtures", "watch_retraction")
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d12_a")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d12_b")


@pytest.fixture
def runs_pair():
    dates = watch_reader.discover_dates(WATCH_DIR)
    return watch_reader.load_run(WATCH_DIR, dates[0]), watch_reader.load_run(WATCH_DIR, dates[1])


def test_discover_dates_finds_both_fixture_runs_ascending():
    assert watch_reader.discover_dates(WATCH_DIR) == ["2026-08-10", "2026-08-17"]


def test_host_with_differing_verdict_in_both_runs_is_retracted(runs_pair):
    run_a, run_b = runs_pair
    retracted = retractions.find_retracted_verdicts(run_a, run_b)
    hosts = {r["host"] for r in retracted}
    assert hosts == {"unchanged.example"}
    row = retracted[0]
    assert row["verdict_a"] == "RDAP_UNREGISTERED · high"
    assert row["verdict_b"] == "INCONCLUSIVE"
    assert row["commit_a"] == "aaa1111"
    assert row["commit_b"] == "bbb2222"
    assert row["date_a"] == "2026-08-10"
    assert row["date_b"] == "2026-08-17"


def test_unchanged_verdict_host_is_excluded(runs_pair):
    run_a, run_b = runs_pair
    hosts = {r["host"] for r in retractions.find_retracted_verdicts(run_a, run_b)}
    assert "still-dark.example" not in hosts


def test_host_present_in_only_one_run_is_excluded(runs_pair):
    run_a, run_b = runs_pair
    hosts = {r["host"] for r in retractions.find_retracted_verdicts(run_a, run_b)}
    assert "only-in-a.example" not in hosts


def test_known_cause_named_for_unregistered_to_inconclusive(runs_pair):
    run_a, run_b = runs_pair
    row = retractions.find_retracted_verdicts(run_a, run_b)[0]
    assert "not delegated" in row["cause"]
    assert "NXDOMAIN" in row["cause"]


def test_card_html_shows_both_verdicts_and_both_commits(runs_pair):
    run_a, run_b = runs_pair
    html = retractions.render_retracted_card_html(run_a, run_b)
    assert "unchanged.example" in html
    assert "RDAP_UNREGISTERED · high" in html
    assert "INCONCLUSIVE" in html
    assert "aaa1111" in html
    assert "bbb2222" in html
    assert "2026-08-10" in html
    assert "2026-08-17" in html
    assert "not deleted" in html


def test_card_html_is_empty_when_no_retraction_found():
    empty_a = {"date": "2026-01-01", "takeoverable": [], "dark_not_takeoverable": []}
    empty_b = {"date": "2026-01-02", "takeoverable": [], "dark_not_takeoverable": []}
    assert retractions.render_retracted_card_html(empty_a, empty_b) == ""


def test_render_retracted_cards_html_no_watch_dir_renders_nothing():
    assert retractions.render_retracted_cards_html(None) == ""


def test_render_retracted_cards_html_single_run_renders_nothing(tmp_path):
    single = tmp_path / "single"
    single.mkdir()
    (single / "2026-08-10.json").write_text('{"date": "2026-08-10", "takeoverable": [], "dark_not_takeoverable": []}')
    assert retractions.render_retracted_cards_html(str(single)) == ""


def test_render_retracted_cards_html_wired_through(tmp_path):
    assert "unchanged.example" in retractions.render_retracted_cards_html(WATCH_DIR)


# --- proves this card is a separate class from D12's state-diff -------------

@pytest.fixture
def census_db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def census_conn(census_db_path):
    c = sqlite3.connect(census_db_path)
    yield c
    c.close()


def test_retracted_host_does_not_enter_d12_changed_table(census_conn, runs_pair):
    """`unchanged.example` has a retracted VERDICT (this module) but its
    mcp_state is unchanged between the two census snapshots (D12's own
    control case) - it must not appear in state-diff CHANGED on the strength
    of the verdict change alone, because the two cards never share a data
    source."""
    run_a, run_b = runs_pair
    retracted_hosts = {r["host"] for r in retractions.find_retracted_verdicts(run_a, run_b)}
    assert "unchanged.example" in retracted_hosts

    result = diff.state_diff(census_conn, "analysis_snapshot_d12_a", "analysis_snapshot_d12_b")
    changed_ids = {r["target_id"] for r in result["changed"]}
    not_comparable_ids = {r["target_id"] for r in result["not_comparable"]}
    assert "unchanged.example:443" not in changed_ids
    assert "unchanged.example:443" not in not_comparable_ids
