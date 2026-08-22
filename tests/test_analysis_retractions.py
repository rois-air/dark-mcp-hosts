"""D13/D33: retracted-verdict treatment (mockup.html #runs, third card).

D33 moved this card's data source from the peer's optional watch/<date>.json
sidecar to the census DB's own `verdicts` table, which is loaded for every
snapshot regardless of whether the peer watcher has ever run. Fully offline:
every fixture is committed under tests/fixtures/analysis_snapshot_d33_*/ and
tests/fixtures/analysis_snapshot_d12_*/ (reused for the D12-boundary proof).
"""
import os
import sqlite3

import pytest

from analysis import diff, load, retractions

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d33_a")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d33_b")


@pytest.fixture
def conn(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_A, db_path)
    load.load_snapshot(FIXTURE_B, db_path)
    c = sqlite3.connect(db_path)
    yield c
    c.close()


# --- find_retracted_verdicts: computed from the verdicts table --------------

def test_host_with_differing_verdict_in_both_snapshots_is_retracted(conn):
    retracted = retractions.find_retracted_verdicts(conn)
    hosts = {r["host"] for r in retracted}
    assert hosts == {"retracted.example"}
    row = retracted[0]
    assert row["verdict_a"] == "RDAP_UNREGISTERED · high"
    assert row["verdict_b"] == "INCONCLUSIVE"
    assert row["snapshot_a"] == "analysis_snapshot_d33_a"
    assert row["snapshot_b"] == "analysis_snapshot_d33_b"


def test_unchanged_verdict_host_is_excluded(conn):
    hosts = {r["host"] for r in retractions.find_retracted_verdicts(conn)}
    assert "unchanged-verdict.example" not in hosts


def test_host_present_in_only_one_snapshot_is_excluded(conn):
    hosts = {r["host"] for r in retractions.find_retracted_verdicts(conn)}
    assert "only-in-a.example" not in hosts


def test_known_cause_named_for_unregistered_to_inconclusive(conn):
    row = retractions.find_retracted_verdicts(conn)[0]
    assert "not delegated" in row["cause"]
    assert "NXDOMAIN" in row["cause"]


# --- D33 acceptance: intra-snapshot disagreement is surfaced, not silently
# folded into a retraction ---------------------------------------------------

def test_intra_snapshot_disagreement_is_found_and_named(conn):
    disagreements = retractions.intra_snapshot_disagreements(conn)
    assert len(disagreements) == 1
    d = disagreements[0]
    assert d["host"] == "disagree.example"
    assert d["snapshot"] == "analysis_snapshot_d33_a"
    labels = {sig["label"] for sig in d["signatures"]}
    assert labels == {"UNREGISTERED", "REGISTERED"}


def test_host_with_intra_snapshot_disagreement_never_appears_in_retractions(conn):
    # disagree.example legitimately differs between the two snapshots too
    # (UNREGISTERED/REGISTERED in A vs INCONCLUSIVE in B) - a naive per-host
    # reduction across A's two ports would pick one value and could report
    # this as a retraction. It must not, because A itself never settles on
    # one signature for this host.
    hosts = {r["host"] for r in retractions.find_retracted_verdicts(conn)}
    assert "disagree.example" not in hosts


def test_disagreement_card_names_the_host_and_both_signatures(conn):
    html = retractions.render_retracted_cards_html(conn)
    assert "disagree.example" in html
    assert "disagreeing verdicts within a single snapshot" in html
    # "REGISTERED" in html is true whenever "UNREGISTERED" is (it's a
    # substring of it), so the two-clause `and` never checked anything the
    # first clause didn't already cover. The joined-signature cell is the
    # real, independently-failing claim: both labels present, distinct.
    assert "REGISTERED / UNREGISTERED" in html


def test_disagreement_card_heading_uses_the_singular_verb_for_one_host(conn):
    # D46: the heading pluralised the noun ("1 host" not "1 hosts") but not
    # the verb ("carry" for both n==1 and n>1) - "1 host carry disagreeing
    # verdicts" is ungrammatical on this fixture's own single-disagreement
    # data.
    html = retractions.render_retracted_cards_html(conn)
    assert "1 host carries disagreeing verdicts" in html
    assert "1 host carry disagreeing verdicts" not in html


# --- rendering ---------------------------------------------------------------

def test_retracted_card_shows_both_verdicts_and_both_snapshots(conn):
    html = retractions.render_retracted_cards_html(conn)
    assert "retracted.example" in html
    assert "RDAP_UNREGISTERED · high" in html
    assert "INCONCLUSIVE" in html
    assert "analysis_snapshot_d33_a" in html
    assert "analysis_snapshot_d33_b" in html
    assert "not deleted" in html


def test_verdict_cell_links_the_snapshot_even_when_checked_at_is_absent(conn):
    # D46 VERIFIED_FAIL: this fixture's verdicts carry no checked_at, so the
    # cell's "when" half fell back to a bare `_e(snapshot)` - unlinked plain
    # text, even though the cell's own run heading right beside it *was* a
    # link. "Every run reference on /runs is a working link" means the
    # fallback too, not just the primary mention.
    html = retractions.render_retracted_cards_html(conn)
    assert '<a href="/drill?snapshot=analysis_snapshot_d33_a">analysis_snapshot_d33_a</a> ' \
        '· <a href="/drill?snapshot=analysis_snapshot_d33_a">analysis_snapshot_d33_a</a>' in html
    assert '<a href="/drill?snapshot=analysis_snapshot_d33_b">analysis_snapshot_d33_b</a> ' \
        '· <a href="/drill?snapshot=analysis_snapshot_d33_b">analysis_snapshot_d33_b</a>' in html


def test_render_never_returns_empty_string_even_with_zero_retractions(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_A, db_path)  # one snapshot alone: no pair is possible
    conn = sqlite3.connect(db_path)
    html = retractions.render_retracted_cards_html(conn)
    assert html != ""
    assert "0 verdicts retracted" in html


def test_zero_retraction_card_names_the_08_10_exclusion_when_recorded(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_A, db_path)
    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT INTO load_exclusions VALUES (?, ?)",
        ("2026-08-10-shodan-only-1581", "captures predate final_host/final_path"),
    )
    conn.commit()
    html = retractions.render_retracted_cards_html(conn)
    assert "0 verdicts retracted" in html
    assert "2026-08-10-shodan-only-1581" in html
    assert "demografix.proxy" in html


def test_zero_retraction_card_carries_no_exclusion_caveat_when_none_recorded(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_A, db_path)
    conn = sqlite3.connect(db_path)
    html = retractions.render_retracted_cards_html(conn)
    assert "demografix.proxy" not in html


def test_render_tolerates_a_database_with_no_load_exclusions_table(tmp_path):
    # A database written before D19 has no load_exclusions table at all -
    # simply zero recorded exclusions, not an error.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_A, db_path)
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TABLE load_exclusions")
    conn.commit()
    html = retractions.render_retracted_cards_html(conn)
    assert "0 verdicts retracted" in html


# --- proves this card is a separate class from D12's state-diff -------------

def test_retracted_host_does_not_enter_d12_diff_at_all(conn):
    """`retracted.example` has a retracted VERDICT (this module, backed by
    the `verdicts` table) but its `state` row (mcp_state=UNREACHABLE) is
    identical in both loaded snapshots - the two cards never share a data
    source, so a verdict-only change must never surface through D12's
    diff, which reads `state` alone and only considers a target at all
    when its mcp_state differs between the two runs."""
    retracted_hosts = {r["host"] for r in retractions.find_retracted_verdicts(conn)}
    assert "retracted.example" in retracted_hosts

    result = diff.state_diff(conn, "analysis_snapshot_d33_a", "analysis_snapshot_d33_b")
    changed_ids = {r["target_id"] for r in result["changed"]}
    not_comparable_ids = {r["target_id"] for r in result["not_comparable"]}
    assert "retracted.example:443" not in changed_ids
    assert "retracted.example:443" not in not_comparable_ids
