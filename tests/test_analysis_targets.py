import datetime
import html
import http.client
import inspect
import json
import os
import re
import shutil
import sqlite3
import threading

import pytest

from analysis import classify, derive, funnel, inventory, load, server, targets

HERE = os.path.dirname(__file__)
FIXTURE = os.path.join(HERE, "fixtures", "analysis_snapshot_d09")
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")
FIXTURE_EXTRA = os.path.join(HERE, "fixtures", "analysis_snapshot_d08_extra")
FIXTURE_D62 = os.path.join(HERE, "fixtures", "analysis_snapshot_d62_resolution_gloss")
FIXTURE_D99_TWO_SIDED = os.path.join(HERE, "fixtures", "analysis_snapshot_d99_two_sided")
FIXTURE_RV09 = os.path.join(HERE, "fixtures", "analysis_snapshot_rv09_rollup")
NOW = "2026-08-18T00:00:00+00:00"


@pytest.fixture
def conn(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    c = sqlite3.connect(db_path)
    inventory.ensure_views(c)
    derive.ensure_view(c)
    yield c
    c.close()


@pytest.fixture
def rv09_conn(tmp_path):
    db_path = str(tmp_path / "rv09_census.sqlite")
    load.load_snapshot(FIXTURE_RV09, db_path)
    c = sqlite3.connect(db_path)
    inventory.ensure_views(c)
    derive.ensure_view(c)
    yield c
    c.close()


@pytest.fixture
def combined_db_path(tmp_path):
    # D49: the D09 fixture alone has only one arm and no PROBABLE/DISABLED
    # band, which can't exercise all twelve (4 mcp_confidence x 4 access x 4
    # arm) filter/value pairs the story measured on the real census. This is
    # the same 4-fixture combination test_analysis_funnel.py's own `db_path`
    # fixture uses, which does have all twelve.
    path = str(tmp_path / "d49_census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE, FIXTURE_EXTRA):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def combined_conn(combined_db_path):
    c = sqlite3.connect(combined_db_path)
    inventory.ensure_views(c)
    derive.ensure_view(c)
    yield c
    c.close()


def _hosts(rows):
    return sorted(r["host"] for r in rows)


# --- filtering ---------------------------------------------------------------

def test_no_filter_returns_every_distinct_host(conn):
    rows, total = targets.query_targets(conn, {}, now=NOW)
    assert total == 8  # 9 seed rows, multi.example's two ports collapse to one host
    assert len(rows) == total
    assert _hosts(rows) == [
        "203.0.113.9", "dark1.example", "dark2.example", "dead1.example",
        "gated.example", "listed.example", "multi.example", "stale.example",
    ]


def test_mcp_confidence_filter_narrows_to_confirmed_rows_only(conn):
    rows, total = targets.query_targets(conn, {"mcp_confidence": "CONFIRMED"}, now=NOW)
    assert total == 3
    assert _hosts(rows) == ["203.0.113.9", "gated.example", "multi.example"]


def test_mcp_state_filter_narrows_to_auth_protected(conn):
    # RV08: mcp_state replaces access as the filterable axis - gated.example
    # is the fixture's one MCP_AUTH_PROTECTED row (access=AUTH_GATED before
    # this story).
    rows, total = targets.query_targets(conn, {"mcp_state": "MCP_AUTH_PROTECTED"}, now=NOW)
    assert _hosts(rows) == ["gated.example"]
    assert total == 1


def test_kind_filter_narrows_to_ip_literal_row(conn):
    rows, total = targets.query_targets(conn, {"kind": "ip"}, now=NOW)
    assert total == 1
    assert rows[0]["host"] == "203.0.113.9"


def test_takeover_filter_narrows_to_takeoverable_only(conn):
    rows, total = targets.query_targets(conn, {"takeover": "takeoverable"}, now=NOW)
    assert total == 1
    assert rows[0]["host"] == "dark1.example"


def test_last_seen_live_never_filter_narrows_to_null_rows(conn):
    rows, total = targets.query_targets(conn, {"last_seen_live": "never"}, now=NOW)
    assert total == 2
    assert _hosts(rows) == ["listed.example", "stale.example"]


def test_last_seen_live_24h_filter_narrows_relative_to_injected_now(conn):
    # gated.example was probed 2026-08-16T00:00:00Z; multi.example a day earlier.
    rows, total = targets.query_targets(
        conn, {"last_seen_live": "24h"}, now="2026-08-16T12:00:00+00:00",
    )
    assert total == 1
    assert rows[0]["host"] == "gated.example"


# --- D30: range filters anchor to the census, never the wall clock ----------

def test_census_now_is_the_max_last_seen_live_not_the_wall_clock(conn):
    # gated.example (2026-08-16T00:00:00) is the latest observation in this
    # fixture - census_now must equal it exactly, never today's real date.
    import datetime
    assert targets.census_now(conn) == datetime.datetime(
        2026, 8, 16, 0, 0, 0, tzinfo=datetime.timezone.utc,
    )


def test_query_targets_with_no_now_given_anchors_to_census_now_not_today(conn):
    # Omitting `now` entirely must still narrow to a non-zero count against
    # this frozen fixture - a wall-clock default (today, years after
    # 2026-08-16) would make every "24h"/"3d" window permanently empty,
    # which is exactly the D30 defect. census_now is gated.example's
    # 2026-08-16T00:00:00, so the 24h window (>= 2026-08-15T00:00:00) also
    # catches multi.example, probed the day before.
    rows, total = targets.query_targets(conn, {"last_seen_live": "24h"})
    assert total == 2
    assert _hosts(rows) == ["gated.example", "multi.example"]


def test_render_body_with_no_now_given_still_narrows_the_24h_filter(conn):
    body = targets.render_body(conn, "last_seen_live=24h")
    assert "gated.example" in body
    assert "multi.example" in body
    assert "listed.example" not in body
    assert "stale.example" not in body


def test_last_seen_live_option_labels_are_relative_to_the_census_freeze_date(conn):
    body = targets.render_body(conn, "")
    assert "2026-08-16" in body  # the fixture's own freeze date, not today's
    assert "last 24h before the 2026-08-16 freeze" in body


# --- D108: the tail beyond the widest named range --------------------------

def test_last_seen_live_older_filter_narrows_to_the_tail_beyond_3d(conn):
    # dark1/dark2/dead1 are all 2026-08-01, older than the 3d cutoff from
    # census_now (2026-08-16) but not NULL - before D108 no option reached
    # them at all: not 'never' (they have a real date), not '24h'/'3d' (too
    # old), so they fell into the 12,321-row gap on the real census. `now`
    # is omitted so it anchors to census_now (2026-08-16), not the wall clock.
    rows, total = targets.query_targets(conn, {"last_seen_live": "older"})
    assert total == 3
    assert _hosts(rows) == ["dark1.example", "dark2.example", "dead1.example"]


def test_last_seen_live_older_excludes_rows_already_reached_by_other_options(conn):
    # never/24h/3d rows must not double up into 'older' too.
    rows, _ = targets.query_targets(conn, {"last_seen_live": "older"})
    older_hosts = set(_hosts(rows))
    assert older_hosts.isdisjoint({"listed.example", "stale.example"})  # never
    assert older_hosts.isdisjoint({"gated.example", "multi.example", "203.0.113.9"})  # 24h/3d


def test_every_rendered_host_row_is_reachable_by_some_last_seen_live_option(conn):
    # AC: driven from the rendered option list over HTTP, so adding a range
    # without covering the tail (D108's own defect) fails this test.
    body = targets.render_body(conn, "")
    select_html = re.search(
        r'<select name="last_seen_live">(.*?)</select>', body, re.DOTALL,
    ).group(1)
    option_values = [v for v in re.findall(r'<option value="([^"]*)"', select_html) if v]
    assert set(option_values) == {"24h", "3d", "older", "never"}

    rows, _ = targets.query_targets(conn, {})
    for row in rows:
        host = row["host"]
        reached = any(
            targets.query_targets(conn, {"last_seen_live": v, "host": host})[1] >= 1
            for v in option_values
        )
        assert reached, f"{host} unreachable by any last_seen_live option"


def test_domain_class_filter_narrows_to_ip_literal(conn):
    rows, total = targets.query_targets(conn, {"domain_class": "IP_LITERAL"}, now=NOW)
    assert total == 1
    assert rows[0]["host"] == "203.0.113.9"


def test_paging_limits_rows_returned_without_changing_the_total(conn):
    rows, total = targets.query_targets(conn, {}, page=1, page_size=3, now=NOW)
    assert total == 8
    assert len(rows) == 3

    rows_page2, total_page2 = targets.query_targets(conn, {}, page=2, page_size=3, now=NOW)
    assert total_page2 == 8
    assert len(rows_page2) == 3
    assert {r["host"] for r in rows}.isdisjoint({r["host"] for r in rows_page2})


# --- D31: a pager -------------------------------------------------------------

def test_parse_page_size_accepts_a_valid_value_silently():
    assert targets._parse_page_size("25", targets.DEFAULT_PAGE_SIZE) == (25, None)


def test_parse_page_size_falls_back_to_default_on_a_non_numeric_value():
    size, note = targets._parse_page_size("abc", targets.DEFAULT_PAGE_SIZE)
    assert size == targets.DEFAULT_PAGE_SIZE
    assert "abc" in note


def test_parse_page_size_clamps_above_the_max():
    size, note = targets._parse_page_size("999999", targets.DEFAULT_PAGE_SIZE)
    assert size == targets.MAX_PAGE_SIZE
    assert note is not None


def test_parse_page_size_clamps_below_the_min():
    size, note = targets._parse_page_size("0", targets.DEFAULT_PAGE_SIZE)
    assert size == targets.MIN_PAGE_SIZE
    assert note is not None


def test_render_body_pager_shows_prev_next_and_a_showing_line(conn):
    body = targets.render_body(conn, "page=2&page_size=3", now=NOW)
    assert "showing 4-6 of 8" in body
    assert 'class="pager"' in body
    assert "page=1" in body  # prev target
    assert "page=3" in body  # next target
    assert "&laquo; prev" in body
    assert "next &raquo;" in body


def test_render_body_pager_carries_the_active_filter_into_prev_and_next(conn):
    body = targets.render_body(conn, "kind=name&page=1&page_size=3", now=NOW)
    # every nav link must still carry kind=name, or paging silently drops the filter
    assert re.search(r'href="\?[^"]*kind=name[^"]*"', body)


def test_render_body_pager_disables_prev_on_the_first_page(conn):
    body = targets.render_body(conn, "page=1&page_size=3", now=NOW)
    assert '<span class="disabled">&laquo; prev</span>' in body


def test_render_body_pager_disables_next_on_the_last_page(conn):
    body = targets.render_body(conn, "page=3&page_size=3", now=NOW)  # 8 rows, 3 pages
    assert "showing 7-8 of 8" in body
    assert '<span class="disabled">next &raquo;</span>' in body


def test_render_body_pager_disables_next_past_the_last_page(conn):
    # D46: the old gate was `showing_end < total` - on an out-of-range page
    # the row set is empty, so showing_end is 0 and 0 < 8 is true, leaving
    # "next »" live and pointing at page 100000. Gate on the page itself
    # being in range instead.
    body = targets.render_body(conn, "page=99999&page_size=3", now=NOW)
    assert '<span class="disabled">next &raquo;</span>' in body
    assert "page=100000" not in body


def test_render_body_page_size_query_param_changes_the_row_count(conn):
    body = targets.render_body(conn, "page_size=3", now=NOW)
    assert "showing 1-3 of 8" in body


def test_render_body_page_size_out_of_range_clamps_and_says_so(conn):
    body = targets.render_body(conn, "page_size=999999", now=NOW)
    assert "showing 1-8 of 8" in body  # clamped to MAX_PAGE_SIZE, still >= the fixture's 8 rows
    assert "out of range" in body


# --- D31: a host substring filter ----------------------------------------------

def test_host_filter_narrows_to_matching_hosts(conn):
    rows, total = targets.query_targets(conn, {"host": "multi"}, now=NOW)
    assert total == 1
    assert rows[0]["host"] == "multi.example"


def test_host_filter_is_a_substring_match_not_an_exact_match(conn):
    rows, total = targets.query_targets(conn, {"host": ".example"}, now=NOW)
    assert total == 7  # every *.example host, not the bare IP row


def test_host_filter_value_with_a_quote_returns_zero_rows_not_an_error(conn):
    rows, total = targets.query_targets(conn, {"host": "o' OR '1'='1"}, now=NOW)
    assert (rows, total) == ([], 0)


def test_rendered_body_has_a_host_search_input_in_the_filter_bar(conn):
    body = targets.render_body(conn, "", now=NOW)
    assert 'name="host"' in body


def test_combining_filters_narrows_further_than_either_alone(conn):
    _, confirmed_total = targets.query_targets(conn, {"mcp_confidence": "CONFIRMED"}, now=NOW)
    _, combined_total = targets.query_targets(
        conn, {"mcp_confidence": "CONFIRMED", "kind": "name"}, now=NOW,
    )
    assert combined_total < confirmed_total


# --- last_seen_source: ABSENT is a first-class filter value -------------------

def test_last_seen_source_probe_seed_absent_partition_the_full_inventory(conn):
    # D57: PROBE/SEED alone left the NULL-source rows (no ABSENT option) with
    # no way to select them - the axis was short of the total by exactly that
    # count. It must now be a true partition: every row falls into exactly
    # one of the three buckets.
    _rows, total = targets.query_targets(conn, {}, now=NOW)
    _rows, probe = targets.query_targets(conn, {"last_seen_source": "PROBE"}, now=NOW)
    _rows, seed = targets.query_targets(conn, {"last_seen_source": "SEED"}, now=NOW)
    _rows, absent = targets.query_targets(conn, {"last_seen_source": "ABSENT"}, now=NOW)
    assert probe + seed + absent == total
    assert absent > 0  # the fixture must actually exercise the new bucket


def test_last_seen_source_absent_never_returns_a_row_with_a_real_source(conn):
    rows, _total = targets.query_targets(conn, {"last_seen_source": "ABSENT"}, now=NOW)
    assert all(row["last_seen_source"] is None for row in rows)


# --- mcp_state: RV08's replacement for the access filter/column ------------

def test_mcp_state_options_partition_the_full_inventory(conn):
    # RV08: unlike access, mcp_state is never NULL - every one of T12's 11
    # states, held/probed or not, covers every row with no ABSENT bucket
    # needed.
    _rows, total = targets.query_targets(conn, {}, now=NOW)
    covered = 0
    for value in targets._MCP_STATE_OPTIONS:
        _rows, count = targets.query_targets(conn, {"mcp_state": value}, now=NOW)
        covered += count
    assert covered == total


def test_mcp_state_control_rendered_options_reach_every_row_over_http(tmp_path):
    # RV08 AC: the option list must be read from the rendered <select> itself
    # (so a state added without a matching option fails this test), and
    # submitting each one over HTTP must produce host-row counts that sum
    # exactly to the unfiltered total.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        status, unfiltered = _get(srv, "/targets")
        assert status == 200
        stripped = re.sub(r"<style>.*?</style>", "", unfiltered, flags=re.S)
        total = int(re.search(r"showing [\d,]+-[\d,]+ of ([\d,]+)", stripped).group(1).replace(",", ""))

        # RV31: mcp_state is now a checkbox group (no more <select multiple>),
        # so the option list is read back from the checkbox values instead.
        group_html = re.search(
            r'<fieldset class="cbgroup"><legend>MCP state.*?</legend>(.*?)</fieldset>', stripped, re.S
        ).group(1)
        option_values = re.findall(r'<input type="checkbox" name="mcp_state" value="([^"]*)"', group_html)
        assert option_values, "the mcp_state checkbox group must render at least one real option"

        covered = 0
        for value in option_values:
            status, body = _get(srv, f"/targets?mcp_state={value}")
            assert status == 200
            body = re.sub(r"<style>.*?</style>", "", body, flags=re.S)
            match = re.search(r"showing [\d,]+-[\d,]+ of ([\d,]+)", body)
            covered += int(match.group(1).replace(",", "")) if match else 0
        assert covered == total
    finally:
        srv.shutdown()
        srv.server_close()


# --- takeover cell: five states, never blank -----------------------------------

def test_every_takeover_cell_is_one_of_the_five_named_states(conn):
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    for row in rows:
        cell = targets.takeover_cell(row["takeover_code"])
        assert cell in targets.TAKEOVER_LABELS.values()
        assert cell.strip() != ""


def test_ip_keyed_row_reads_na_kind_ip_regardless_of_verdict_state(conn):
    rows, _ = targets.query_targets(conn, {"kind": "ip"}, now=NOW)
    assert targets.takeover_cell(rows[0]["takeover_code"]) == "n/a — kind=ip"


def test_dark_takeoverable_row_reads_takeoverable(conn):
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    row = next(r for r in rows if r["host"] == "dark1.example")
    assert targets.takeover_cell(row["takeover_code"]) == "takeoverable"


def test_dark_not_takeoverable_row_reads_judged_not_takeoverable(conn):
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    row = next(r for r in rows if r["host"] == "dark2.example")
    assert targets.takeover_cell(row["takeover_code"]) == "judged, not takeoverable"


def test_wide_dark_row_with_a_verdict_still_reads_its_verdict_not_not_dark(conn):
    # dead1.example is DEAD_A_RECORD - wide-dark (in scope for stage 4) but
    # not narrow-dark. It DOES carry a verdict (takeoverable=False). This is
    # the case that would break if 'not dark' were gated on the funnel's
    # NARROW dark definition instead of the WIDE one stage 4 actually uses:
    # a judged host would wrongly read 'not dark', hiding a real verdict.
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    row = next(r for r in rows if r["host"] == "dead1.example")
    assert targets.takeover_cell(row["takeover_code"]) == "judged, not takeoverable"


def test_live_non_dark_row_reads_not_dark_never_checked_is_reserved_for_dark_hosts(conn):
    # D35: multi.example is ALIVE_MCP - live, never dark under any
    # definition - and was never sent to stage 4 at all. Before this fix it
    # read 'never checked', which told the reader the pipeline had skipped
    # it rather than that it was correctly out of scope (38,619 rows
    # misclassified this way on the real census).
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    row = next(r for r in rows if r["host"] == "multi.example")
    assert targets.takeover_cell(row["takeover_code"]) == "not dark"


# --- RV09: host-grain rollup - state and takeover verdict ranked independently

def test_confidence_and_takeover_representative_ports_can_differ(rv09_conn):
    # split.example: port 443 is MCP_OPEN (wins the mcp_confidence/mcp_state
    # ranking) and carries no verdict at all; port 8080 is dark (NO_DNS) and
    # carries the host's only verdict, at high confidence. Before RV09 the
    # host row took its verdict fields from port 443 (the state winner) too,
    # so a real, high-confidence takeoverable verdict sitting on 8080 was
    # invisible - the host read 'not dark' off 443's own live resolution
    # status instead (see test_port_rows_show_each_ports_own_takeover_verdict
    # for that port-level proof).
    rows, _ = targets.query_targets(rv09_conn, {}, now=NOW)
    row = next(r for r in rows if r["host"] == "split.example")
    assert row["mcp_confidence"] == "CONFIRMED"
    assert row["mcp_state"] == "MCP_OPEN"
    assert row["port"] == 443
    assert targets.takeover_cell(row["takeover_code"]) == "takeoverable"
    assert row["takeover_port"] == 8080


def test_takeover_rollup_prefers_highest_confidence_verdict_among_ports(rv09_conn):
    # dualdark.example: both ports carry the identical (weak) mcp_state, so
    # the state ranking tie-breaks to port 443 - but port 443's own verdict
    # is only low-confidence, while port 8080's is high-confidence. The row
    # must show the high-confidence verdict regardless of which port the
    # unrelated state tie-break happened to prefer. checked_at distinguishes
    # which port's verdict actually won (verdict_platform/method aren't
    # columns on this table, but each port's checked_at is unique in the
    # fixture, so it doubles as proof of provenance).
    rows, _ = targets.query_targets(rv09_conn, {}, now=NOW)
    row = next(r for r in rows if r["host"] == "dualdark.example")
    assert row["port"] == 443  # the state-ranking tie-break, unaffected by RV09
    assert row["takeover_port"] == 8080  # the higher-confidence verdict's port
    assert targets.takeover_cell(row["takeover_code"]) == "takeoverable"
    assert row["checked_at"] == "2026-08-20T02:00:00Z"  # port 8080's verdict, not 443's


def test_port_rows_show_each_ports_own_takeover_verdict(rv09_conn):
    rows = targets.port_rows(rv09_conn, "split.example")
    port_443, port_8080 = rows
    assert port_443["port"] == 443
    assert targets.takeover_cell(port_443["takeover_code"]) == "not dark"
    assert port_8080["port"] == 8080
    assert targets.takeover_cell(port_8080["takeover_code"]) == "takeoverable"


def test_rendered_takeover_cell_notes_the_port_when_it_differs_from_state_port(rv09_conn):
    body = targets.render_body(rv09_conn, "expand=split.example", now=NOW)
    assert '<span class="pill r">takeoverable</span> <span class="n">(port 8080)</span>' in body
    # the expansion makes the split visible in one click: each port's own
    # verdict, not just the host row's rolled-up maximum.
    assert 'takeover not dark' in body  # port 443's own verdict
    assert 'takeover takeoverable' in body  # port 8080's own verdict


def test_takeover_cell_html_omits_the_port_note_when_ports_match():
    assert targets.takeover_cell_html("takeoverable", 443, 443) == (
        '<td><span class="pill r">takeoverable</span></td>'
    )


def test_takeover_cell_html_adds_the_port_note_only_for_judged_states():
    # never_checked/not_dark/ip_na carry no real verdict at all, so a port
    # note on them would misleadingly imply one - only the two states that
    # ARE a verdict (takeoverable/not_takeoverable) ever show it.
    assert "port" not in targets.takeover_cell_html("not_dark", 8080, 443)
    assert "port" not in targets.takeover_cell_html("never_checked", 8080, 443)
    assert "port" not in targets.takeover_cell_html("ip_na", 8080, 443)
    assert "(port 8080)" in targets.takeover_cell_html("not_takeoverable", 8080, 443)


def test_host_and_port_grain_port_counts_still_reconcile(rv09_conn):
    # RV09 changes WHICH port's verdict represents a host, never how many
    # ports/hosts exist - the same reconciliation D49/D92's own tests check.
    for host in ("split.example", "dualdark.example"):
        port_grain = rv09_conn.execute(
            "SELECT COUNT(*) FROM inventory WHERE host = ?", (host,)
        ).fetchone()[0]
        host_grain = rv09_conn.execute(
            "SELECT port_count FROM inventory_host_derived WHERE host = ?", (host,)
        ).fetchone()[0]
        assert port_grain == host_grain == 2


def test_takeover_case_sql_distinguishes_all_five_states_directly():
    # The CASE expression itself, exercised in isolation against every
    # branch it can take - independent of any committed fixture, so this
    # keeps testing all five branches even if a fixture never happens to
    # carry a 'wide-dark, no verdict yet' row (this repo's committed D09
    # fixture doesn't: every wide-dark row in it already has a verdict).
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE t (kind TEXT, resolution_status TEXT, verdict_takeoverable INTEGER)")
    db.executemany(
        "INSERT INTO t VALUES (?, ?, ?)",
        [
            ("ip", "ALIVE_MCP", None),        # ip_na, regardless of anything else
            ("name", "ALIVE_MCP", None),      # not_dark: live, no verdict
            ("name", "NO_DNS", None),         # never_checked: dark, no verdict yet
            ("name", "DANGLING_CNAME", 1),    # takeoverable
            ("name", "DEAD_A_RECORD", 0),     # not_takeoverable: wide-dark, judged
            # D37: coppertruth.net shape - resolution_status is now LIVE but a
            # real stage-4 verdict (frozen from when it was probed dark) still
            # exists. A verdict that exists must win over the liveness read.
            ("name", "ALIVE_NOT_MCP", 1),     # takeoverable, not 'not_dark'
            ("name", "ALIVE_NOT_MCP", 0),     # not_takeoverable, not 'not_dark'
        ],
    )
    codes = [
        r[0] for r in db.execute(f"SELECT {targets._TAKEOVER_CASE_SQL} FROM t").fetchall()
    ]
    assert codes == [
        "ip_na", "not_dark", "never_checked", "takeoverable", "not_takeoverable",
        "takeoverable", "not_takeoverable",
    ]


# --- D37: a verdict that exists always wins over a liveness inference --------

def test_takeover_partition_assertion_passes_on_the_fixture_and_returns_bucket_counts(conn):
    counts = targets.assert_takeover_partition(conn)
    assert sum(counts.values()) == 8  # the fixture's own total host-grain row count
    assert set(counts) <= set(targets.TAKEOVER_LABELS)


def test_takeover_partition_assertion_raises_on_an_injected_unknown_code():
    with pytest.raises(AssertionError, match="outside the five known states"):
        targets._assert_five_states_partition(["takeoverable", "bogus"])


def _d37_snapshot(tmp_path):
    """Copy of the committed D09 fixture with one host added: a target whose
    CURRENT resolution_status is live but that still carries a real stage-4
    verdict - the coppertruth.net shape D37 fixes. SHA256SUMS is dropped
    after mutating the JSON files so the loader reports the snapshot
    not_verifiable instead of raising a checksum mismatch."""
    dest = str(tmp_path / "d37_snapshot")
    shutil.copytree(FIXTURE, dest)
    os.remove(os.path.join(dest, "SHA256SUMS"))

    seed_path = os.path.join(dest, "01_seed.json")
    with open(seed_path) as f:
        seed = json.load(f)
    seed.append({
        "target_id": "livejudged.example:443", "authority": "livejudged.example",
        "port": 443, "kind": "name", "connect_ips": ["203.0.113.14"],
        "paths": [], "aliases": [],
        "sources": [{"source": "shodan", "observed_at": "2026-08-01T00:00:00Z",
                      "evidence": "medium: banner session-id leak", "query": "port:443 mcp-session-id"}],
        "meta": {}, "ssl": None,
    })
    with open(seed_path, "w") as f:
        json.dump(seed, f)

    state_path = os.path.join(dest, "03_state.json")
    with open(state_path) as f:
        state = json.load(f)
    state.append({
        "target_id": "livejudged.example:443", "host": "livejudged.example", "port": 443,
        "resolution_status": "ALIVE_NOT_MCP", "evidence": {"reason": "fixture"},
        "dark_hosts": [], "liveness": "HTTP_OK", "mcp_state": "NOT_MCP_UNVERIFIED",
        "framework": None, "cors_scope": None, "oauth_resource_metadata": None,
        "oauth_implied_host": None, "oauth_implied_path": None,
        "modern_supported_versions": None, "protocol_version": None,
        "protocol_version_source": None, "protocol_version_offered": "2025-11-25",
    })
    with open(state_path, "w") as f:
        json.dump(state, f)

    verdicts_path = os.path.join(dest, "04_verdicts.json")
    with open(verdicts_path) as f:
        verdicts = json.load(f)
    verdicts.append({
        "target_id": "livejudged.example:443", "host": "livejudged.example",
        "resolution_status": "NO_DNS", "rdap_status": "UNREGISTERED",
        "judged_host": "livejudged.example", "provenance": "PUBLISHED_LISTING",
        "checked_at": "2026-08-17T03:00:00Z",
        "verdict": {"takeoverable": True, "method": "RDAP_UNREGISTERED",
                    "platform": None, "confidence": "high", "review": False},
    })
    with open(verdicts_path, "w") as f:
        json.dump(verdicts, f)

    return dest


def test_takeoverable_filter_rendered_over_http_includes_the_live_judged_host(tmp_path):
    # D37's own instruction: verify against the RENDERED BYTES over HTTP, not
    # a function return - and the rendered count must equal the independently
    # computed DB count, never a hardcoded literal.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(_d37_snapshot(tmp_path), db_path)
    db_conn = sqlite3.connect(db_path)
    inventory.ensure_views(db_conn)
    derive.ensure_view(db_conn)
    expected = db_conn.execute(
        "SELECT count(*) FROM inventory_host_derived WHERE verdict_takeoverable=1"
    ).fetchone()[0]
    db_conn.close()
    assert expected == 2  # dark1.example (already covered) + livejudged.example

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?takeover=takeoverable")
        assert status == 200
        assert "livejudged.example" in body
        assert "dark1.example" in body
        assert f"showing 1-{expected} of {expected}" in body
        # Isolate THIS row's own <tr>...</tr> - not a fragment between two
        # occurrences of the hostname within its own row (the expand-toggle
        # href and the mono <td> both carry it), which round 2 proved can be
        # empty of the takeover cell entirely and pass vacuously even when
        # the cell renders "not dark". Anchor on the unique mono-host <td>,
        # walk back to that row's opening <tr and forward to its own </tr>.
        marker = f'<td class="mono">{targets._e("livejudged.example")}</td>'
        marker_pos = body.index(marker)
        row_start = body.rindex("<tr", 0, marker_pos)
        row_end = body.index("</tr>", marker_pos) + len("</tr>")
        row = body[row_start:row_end]
        assert "livejudged.example" in row
        assert ">takeoverable<" in row
        assert ">not dark<" not in row
    finally:
        srv.shutdown()
        srv.server_close()


def test_takeoverable_and_not_dark_render_distinct_pill_variants(tmp_path):
    # D42: before this story `takeoverable` and `not dark` were both plain
    # grey text in the same column - the severity colour channel (a red
    # pill for the actionable state) was gone. Both states occur on this
    # one fixture with no filter, so this checks the ACTUAL page a reader
    # sees, not two isolated single-state renders that could each pass
    # while the column still looked identical between them.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(_d37_snapshot(tmp_path), db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?page_size=200")
        assert status == 200
        assert '<span class="pill r">takeoverable</span>' in body
        assert '<td class="gloss">not dark</td>' in body
    finally:
        srv.shutdown()
        srv.server_close()


# --- NULL last_seen_live always shows its reason ------------------------------

def test_null_last_seen_live_renders_its_reason_code_never_blank(conn):
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    stale = next(r for r in rows if r["host"] == "stale.example")
    listed = next(r for r in rows if r["host"] == "listed.example")
    assert stale["last_seen_live"] is None
    assert targets.last_seen_cell(stale["last_seen_live"], stale["last_seen_live_reason"]) \
        == "never — SOURCE_HAS_NO_TIMESTAMP"
    assert targets.last_seen_cell(listed["last_seen_live"], listed["last_seen_live_reason"]) \
        == "never — SOURCE_IS_A_LISTING"


# --- D30: rendered dates carry no microseconds and no offset -----------------

def test_last_seen_cell_renders_minute_precision_no_offset_no_microseconds():
    cell = targets.last_seen_cell("2026-08-12T18:14:12+00:00", None)
    assert cell == "2026-08-12 18:14"
    assert "+00:00" not in cell
    assert "." not in cell


def test_bare_date_takes_only_the_date_component_from_any_iso_shape():
    assert targets._bare_date("2026-08-17T00:00:00Z") == "2026-08-17"
    assert targets._bare_date("2026-08-17T00:00:00+00:00") == "2026-08-17"
    assert targets._bare_date(None) is None


def test_rendered_body_checked_at_column_is_a_bare_date(conn):
    rows, _ = targets.query_targets(conn, {}, now=NOW)
    dark1 = next(r for r in rows if r["host"] == "dark1.example")
    assert dark1["checked_at"] == "2026-08-17T00:00:00Z"  # raw column, unmodified
    body = targets.render_body(conn, "", now=NOW)
    assert "2026-08-17T00:00:00Z" not in body
    assert "<td>2026-08-17</td>" in body


# --- host/port expand ----------------------------------------------------------

def test_expanding_a_multi_port_host_reveals_one_row_per_port(conn):
    rows = targets.port_rows(conn, "multi.example")
    assert [r["port"] for r in rows] == [443, 8080]
    assert rows[0]["mcp_state"] == "MCP_OPEN"
    assert rows[1]["mcp_state"] == "NOT_MCP_UNVERIFIED"


def test_rendered_body_shows_port_rows_only_for_the_expanded_host(conn):
    body = targets.render_body(conn, "expand=multi.example", now=NOW)
    # D36: mcp_state is now routed through cards.first_use_gloss, so the raw
    # enum is wrapped in <code> rather than sitting bare after the arrow.
    assert (":443 &rarr; <code>MCP_OPEN</code>" in body
            or ":443 → <code>MCP_OPEN</code>" in body)
    assert ":8080" in body
    # a non-expanded host's ports must not appear as sub-rows
    assert body.count('class="sub"') == 2


def test_expanding_a_second_row_does_not_collapse_the_first(conn):
    # D57 was reported as: expanding row B silently collapses row A because
    # "the last expand parameter wins". `expand` is a comma-separated SET
    # (not a single value), so two hosts named together must both render
    # their port sub-rows, and each row's OWN toggle link must carry every
    # currently-expanded host plus itself (collapse links carry the rest).
    body = targets.render_body(conn, "expand=multi.example,dark1.example", now=NOW)
    assert body.count('class="sub"') == 3  # multi.example's 2 ports + dark1.example's 1
    assert "▾" in body  # both expanded rows show the collapse arrow
    # A third, not-yet-expanded row's toggle link must add itself to BOTH
    # already-expanded hosts, never replace them.
    toggle_hrefs = re.findall(r'href="\?([^"]*)"', body)
    stale_toggle = next(h for h in toggle_hrefs if h.startswith("expand=dark1.example%2Cmulti.example%2Cstale"))
    assert stale_toggle  # found - proves the set carries all three, not just the clicked one


# --- RV28: the expander is a real control, with a scroll anchor --------------

def test_expand_link_carries_a_fragment_anchor_to_its_own_row(conn):
    body = targets.render_body(conn, "", now=NOW)
    # multi.example is index 6 (0-based) in the host-sorted, 8-row fixture.
    assert 'id="t-row-6"' in body
    hrefs = re.findall(r'href="\?([^"]*)"', body)
    toggle = next(h for h in hrefs if "expand=multi.example" in h)
    assert toggle.endswith("#t-row-6")


def test_expand_anchor_is_present_and_unique_for_a_row_far_down_the_page(conn):
    body = targets.render_body(conn, "", now=NOW)
    # stale.example sorts last (index 7) in the 8-row fixture - "far down".
    assert body.count('id="t-row-7"') == 1
    hrefs = re.findall(r'href="\?([^"]*)"', body)
    toggle = next(h for h in hrefs if "expand=stale.example" in h)
    assert toggle.endswith("#t-row-7")
    # every row anchor on the page is unique
    row_ids = re.findall(r'id="(t-row-\d+)"', body)
    assert len(row_ids) == len(set(row_ids)) == 8


def test_expander_has_an_accessible_name_and_is_not_a_bare_glyph(conn):
    body = targets.render_body(conn, "", now=NOW)
    assert 'aria-label="Expand multi.example' in body
    # a real hit area, not a bare inline glyph with no styling hook
    assert '.exp a{' in server._STYLE


def test_collapsing_carries_the_same_row_anchor_as_expanding(conn):
    body = targets.render_body(conn, "expand=multi.example", now=NOW)
    assert 'id="t-row-6"' in body
    assert 'aria-label="Collapse multi.example' in body
    # the collapse link for multi.example's own row still targets its row id
    own_row_toggle = re.search(r'id="t-row-6".*?href="\?([^"]*)"', body, re.S).group(1)
    assert own_row_toggle.endswith("#t-row-6")


def test_expand_and_collapse_work_with_scripting_unavailable(conn):
    # RV28 AC5: no JS is involved at all - expand/collapse is a plain link
    # with a query string and a fragment, so it works with scripting off.
    collapsed = targets.render_body(conn, "", now=NOW)
    assert "<script" not in collapsed
    expanded = targets.render_body(conn, "expand=multi.example", now=NOW)
    assert "<script" not in expanded
    assert expanded.count('class="sub"') == 2
    assert 'id="t-row-6"' in expanded


# --- D109: `expand` is a link-persisted value too, and must be validated ------

def test_expand_naming_an_unknown_host_is_named_and_dropped_from_every_link(conn):
    body = targets.render_body(conn, "expand=zzz-not-a-host.invalid", now=NOW)
    assert "'zzz-not-a-host.invalid' isn't a host on this page" in html.unescape(body)
    hrefs = re.findall(r'href="\?([^"]*)"', body)
    assert not any("zzz-not-a-host.invalid" in h for h in hrefs)
    # dropping it must not just silently vanish either - no expand at all
    assert body.count('class="sub"') == 0


def test_expand_naming_several_unknown_hosts_names_every_one(conn):
    body = targets.render_body(conn, "expand=nonexistent,alsonone", now=NOW)
    assert "'alsonone,nonexistent' isn't a host on this page" in html.unescape(body)
    hrefs = re.findall(r'href="\?([^"]*)"', body)
    assert not any("nonexistent" in h or "alsonone" in h for h in hrefs)


def test_expand_mixing_a_known_and_an_unknown_host_keeps_the_known_one_expanded(conn):
    body = targets.render_body(conn, "expand=multi.example,zzz-not-a-host.invalid", now=NOW)
    # the real host still expands - only the unknown token is rejected
    assert body.count('class="sub"') == 2
    assert "'zzz-not-a-host.invalid' isn't a host on this page" in html.unescape(body)
    hrefs = re.findall(r'href="\?([^"]*)"', body)
    assert not any("zzz-not-a-host.invalid" in h for h in hrefs)
    assert any("multi.example" in h for h in hrefs)


# --- D31: per-port evidence, not a repeated enum -------------------------------

def test_port_rows_carry_protocol_version_and_endpoint_path(conn):
    rows = targets.port_rows(conn, "multi.example")
    port_443, port_8080 = rows
    assert port_443["protocol_version"] == "2025-11-25"
    assert port_443["endpoint_path"] == "/mcp"
    assert port_8080["protocol_version"] is None
    assert port_8080["endpoint_path"] == "/status"


# --- RV01: inventory_derived(host) index, so port_rows stops full-scanning --

def test_inventory_derived_has_a_host_index_after_load(conn):
    names = {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='inventory_derived'"
        )
    }
    assert "idx_inventory_derived_host" in names


def test_port_rows_query_uses_the_host_index_not_a_full_scan(conn):
    plan = conn.execute(
        "EXPLAIN QUERY PLAN SELECT port, mcp_state, resolution_status, protocol_version, "
        "target_id, snapshot FROM inventory_derived WHERE host = ? ORDER BY port",
        ("multi.example",),
    ).fetchall()
    detail = " ".join(row[-1] for row in plan)
    assert "idx_inventory_derived_host" in detail
    assert "SCAN inventory_derived" not in detail


def test_expanded_multi_port_host_shows_a_distinguishable_detail_per_port(conn):
    body = targets.render_body(conn, "expand=multi.example", now=NOW)
    assert "protocol 2025-11-25" in body
    assert "<code>/mcp</code>" in body
    assert "<code>/status</code>" in body
    # the two sub-rows must not be identical strings - that is the defect
    sub_rows = re.findall(r'<tr class="sub">.*?</tr>', body)
    assert len(sub_rows) == 2
    assert sub_rows[0] != sub_rows[1]


# --- D62: resolution_status was the one bare enum in the sub-row -------------

def test_every_enum_token_in_expanded_sub_rows_is_glossed_on_first_use(tmp_path):
    # AC1: over HTTP, with at least three expanded multi-port hosts, every
    # distinct [A-Z][A-Z0-9_]{2,} token found inside tr.sub cells must carry
    # a .gloss on its FIRST occurrence. Before D62, resolution_status
    # (ALIVE_MCP, NO_DNS, DANGLING_CNAME, DEAD_A_RECORD, ALIVE_NOT_MCP) had
    # no gloss map at all, so this failed on exactly those five tokens while
    # the mcp_state tokens (already glossed since D36) passed clean.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_D62, db_path)

    # Independently derived from the DB, never hardcoded - the set of
    # resolution_status values this fixture actually carries, so the sweep
    # below can assert they were swept rather than merely not contradicted.
    check_conn = sqlite3.connect(db_path)
    inventory.ensure_views(check_conn)
    derive.ensure_view(check_conn)
    expected_resolution_statuses = {
        row["resolution_status"]
        for host in ("mp-alive.example", "mp-dark.example", "mp-dead.example")
        for row in targets.port_rows(check_conn, host)
    }
    check_conn.close()
    assert len(expected_resolution_statuses) == 5  # this fixture's whole point

    srv = _running_server(db_path)
    try:
        status, body = _get(
            srv, "/targets?expand=mp-alive.example,mp-dark.example,mp-dead.example"
        )
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    sub_rows = re.findall(r'<tr class="sub">.*?</tr>', body, re.S)
    assert len(sub_rows) == 6  # 3 hosts x 2 ports each - all three expanded at once

    # RV08: the host-grain row itself now also renders its own (rollup)
    # mcp_state/resolution_status as <code> tokens, ahead of the expanded
    # sub-rows in document order - a value's FIRST occurrence on the page can
    # therefore be the host row, not the sub-row underneath it, so the sweep
    # runs over the whole TABLE (host rows + sub-rows), not just the
    # sub-rows in isolation (D62's original scope). Scoped to `<table>...
    # </table>` rather than the whole body so the caveats below it - which
    # legitimately carry their own unrelated <code>-wrapped tokens, e.g.
    # SOURCE_HAS_NO_TIMESTAMP in the empty-date caveat - can never be
    # mistaken for a table cell.
    table_html = re.search(r"<table>.*?</table>", body, re.S).group(0)

    # An enum value always renders inside <code>...</code> (cards.first_use_
    # gloss's own contract) - scanning for [A-Z][A-Z0-9_]{2,} tokens INSIDE
    # <code> (rather than the whole blob, which also contains the gloss's own
    # explanatory prose - "resolves and served MCP..." legitimately contains
    # the bare word "MCP") is what makes this a check on the enum cells
    # themselves, not a false positive on their own descriptions. The token
    # set is still DERIVED from the rendered bytes, never enumerated here - a
    # future enum value added upstream is caught by this same test without
    # an edit.
    seen = set()
    tokens_in_order = []
    for m in re.finditer(r"<code>([A-Z][A-Z0-9_]{2,})</code>", table_html):
        token = m.group(1)
        if token not in seen:
            seen.add(token)
            tokens_in_order.append((token, m.end()))
    assert len(tokens_in_order) >= 2  # at least one mcp_state + one resolution_status token
    # Every resolution_status value this fixture carries must actually have
    # been swept as a <code>-wrapped token - if it were still rendered bare
    # (this story's own defect), it would be invisible to the <code> regex
    # above and the loop below would pass vacuously over mcp_state alone.
    assert expected_resolution_statuses <= seen, (
        f"resolution_status values never rendered inside <code>: "
        f"{expected_resolution_statuses - seen}"
    )

    for token, end in tokens_in_order:
        tail = table_html[end:end + 40]
        assert tail.startswith(' <span class="gloss">'), (
            f"{token!r} first occurrence in the table has no gloss: {tail!r}"
        )


# --- URL state round-trips exactly --------------------------------------------

def test_filter_state_round_trips_through_a_url_query_string():
    original = {"mcp_confidence": "CONFIRMED", "access": "OPEN", "kind": "ip"}
    qs = targets.filters_to_query_string(original)
    assert targets.parse_query_string(qs) == original


def test_empty_filter_values_are_dropped_from_the_url_not_encoded_as_any():
    qs = targets.filters_to_query_string({"mcp_confidence": "CONFIRMED", "access": ""})
    assert "access" not in qs
    assert "mcp_confidence=CONFIRMED" in qs


# --- parameterisation: a quote must never be interpolated into the SQL -------

def test_filter_value_containing_a_quote_returns_zero_rows_not_an_error(conn):
    rows, total = targets.query_targets(conn, {"arm": "' OR '1'='1"}, now=NOW)
    assert (rows, total) == ([], 0)


def test_filter_value_containing_a_quote_does_not_widen_the_result_set(conn):
    # A naive f-string WHERE clause built from this value would turn into
    # `mcp_state = '' OR '1'='1'` - true for every row. Parameterised binding
    # must not.
    rows, total = targets.query_targets(conn, {"mcp_state": "x' OR '1'='1"}, now=NOW)
    assert (rows, total) == ([], 0)


# --- row count matches what's displayed ---------------------------------------

def test_caveat_names_both_reason_codes_and_the_ip_keyed_row_figures(conn):
    # D24: the caveat's IP-keyed figures must be computed live, at THIS
    # table's own host grain - not string literals quoting a different
    # grain's numbers.
    body = targets.render_body(conn, "", now=NOW)
    summary = targets.ip_keyed_summary(conn)
    assert summary == {"total": 1, "mcp_positive": 1, "open_count": 1}
    assert "SOURCE_HAS_NO_TIMESTAMP" in body
    assert "SOURCE_IS_A_LISTING" in body
    assert f'<b>{summary["total"]} IP-keyed rows</b>' in body
    assert f'{summary["mcp_positive"]} MCP-positive results' in body
    assert f'including {summary["open_count"]} open' in body
    assert inventory.IP_EXCLUSION_REASON in html.unescape(body)


def test_ip_keyed_followup_is_seeded_with_a_query_that_actually_names_a_snapshot(tmp_path):
    # D57: this followup used to be seeded with IP_KEYED_SUMMARY_SQL, which
    # has no snapshot column at all - a "which snapshots contributed..."
    # question can't be answered by re-running it. The seeded query must
    # both appear in the followup href and actually produce a snapshot
    # column when run through D05's own read-only execution path.
    from urllib.parse import unquote_plus
    from analysis import sql as sql_module

    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    conn = sqlite3.connect(db_path)
    inventory.ensure_views(conn)
    derive.ensure_view(conn)
    body = targets.render_body(conn, "", now=NOW)
    conn.close()

    match = re.search(r'href="[^"]*sql=([^"&]+)"[^>]*>Which snapshots contributed', body)
    assert match, "the IP-keyed followup link is missing"
    seeded_sql = unquote_plus(match.group(1))
    result = sql_module.run_sql(seeded_sql, db_path=db_path)
    assert "snapshot" in result.columns


def test_caveat_ip_figures_change_when_the_fixture_set_changes(tmp_path):
    # Proves the figures are re-derived from the connection, not hardcoded:
    # loading a second snapshot that adds another IP-keyed host must move
    # every one of the three numbers.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    load.load_snapshot(
        os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry"), db_path
    )
    conn2 = sqlite3.connect(db_path)
    try:
        summary = targets.ip_keyed_summary(conn2)
        assert summary == {"total": 2, "mcp_positive": 2, "open_count": 2}
        body = targets.render_body(conn2, "", now=NOW)
        assert "<b>2 IP-keyed rows</b>" in body
    finally:
        conn2.close()


# --- D56: caveat denominators must not silently disagree with an active filter -----

@pytest.mark.parametrize("query_string", ["", "host=multi", "mcp_confidence=CONFIRMED", "kind=ip"])
def test_caveats_state_they_are_not_scoped_to_the_active_filter(conn, query_string):
    # Both the Checked caveat and the IP-keyed/empty-date caveat are computed
    # over the whole census regardless of the table's active filter (D24's
    # numbers are the whole-union numbers, D46's checked_at split likewise) -
    # under at least three distinct filters they must say so explicitly
    # rather than sit under a filtered table implying they describe it.
    body = targets.render_body(conn, query_string, now=NOW)
    assert "not scoped to the filter above" in body


def test_ip_caveat_does_not_claim_ip_rows_appear_once_kind_excludes_them(conn):
    # D56 criterion 3: at ?kind=name every IP-keyed row (kind='ip') has
    # already been filtered out of the table above - the caveat must not go
    # on claiming they "appear in the default view below like any other host
    # row".
    unfiltered = targets.render_body(conn, "", now=NOW)
    assert "appear in the default view below like any other host row" in unfiltered

    filtered = targets.render_body(conn, "kind=name", now=NOW)
    assert "appear in the default view below like any other host row" not in filtered
    assert "excluded from the view below by the active" in filtered
    assert "Kind" in filtered


def test_ip_caveat_still_claims_it_appears_when_kind_ip_is_selected(conn):
    # The opposite filter value (kind=ip) narrows TO the IP-keyed rows, not
    # away from them - the original claim still holds and must not flip.
    body = targets.render_body(conn, "kind=ip", now=NOW)
    assert "appear in the default view below like any other host row" in body


# --- D78: the flip must be driven by ACTUAL survival under any of the 11 ---
# select axes, not by a `kind`-only special case ------------------------------

def _direct_ip_survivor_count(conn, key, value, now):
    """Independent of targets._ip_rows_surviving_filter / _apply_filters -
    counts IP-keyed host rows (`inventory_ip_host_derived`) matching ONE
    filter value, using either a plain column equality or (for the three
    axes with special semantics) the same rule the UI documents for that
    axis, so this check cannot pass merely by re-running the code under
    test against itself."""
    if key == "last_seen_source":
        if value == "ABSENT":
            return conn.execute(
                f"SELECT COUNT(*) FROM inventory_ip_host_derived WHERE {key} IS NULL"
            ).fetchone()[0]
        return conn.execute(
            f"SELECT COUNT(*) FROM inventory_ip_host_derived WHERE {key} = ?", (value,)
        ).fetchone()[0]
    if key == "last_seen_live":
        if value == "never":
            return conn.execute(
                "SELECT COUNT(*) FROM inventory_ip_host_derived WHERE last_seen_live IS NULL"
            ).fetchone()[0]
        days = targets._LAST_SEEN_LIVE_RANGES[value]
        cutoff = (
            targets._parse_now(now) - datetime.timedelta(days=days)
        ).replace(microsecond=0).isoformat()
        return conn.execute(
            "SELECT COUNT(*) FROM inventory_ip_host_derived WHERE last_seen_live >= ?", (cutoff,)
        ).fetchone()[0]
    if key == "takeover":
        # kind='ip' rows are unconditionally 'ip_na' by the shared CASE
        # (targets._TAKEOVER_CASE_SQL, tested independently by D35/D37) -
        # every other takeover value excludes every IP row by construction.
        return conn.execute(
            f"SELECT COUNT(*) FROM (SELECT *, {targets._TAKEOVER_CASE_SQL} AS takeover_code "
            "FROM inventory_ip_host_derived) WHERE takeover_code = ?", (value,)
        ).fetchone()[0]
    if key == "dark_reach":
        # D92: _HIDDEN_DARK_WHERE's first clause requires a host present in
        # `inventory` with kind != 'ip' - an IP-keyed host row never matches
        # that by construction, so this excludes every IP row unconditionally,
        # the same way domain_class/paas_zone already do.
        return 0
    if key == "review":
        # RV23: stage 4 never judges an IP-keyed row (it has no domain to
        # take over), so verdict_review is NULL on every IP row - out_of_scope
        # includes all of them, deferred/answered exclude all of them.
        column = {"deferred": "verdict_review = 1", "answered": "verdict_review = 0",
                  "out_of_scope": "verdict_review IS NULL"}[value]
        return conn.execute(
            f"SELECT COUNT(*) FROM inventory_ip_host_derived WHERE {column}"
        ).fetchone()[0]
    return conn.execute(
        f"SELECT COUNT(*) FROM inventory_ip_host_derived WHERE {key} = ?", (value,)
    ).fetchone()[0]


def test_ip_caveat_clause_flips_with_actual_survival_on_every_select_axis(combined_conn):
    # D78: targets.py:116-133's old _ip_view_clause tested only
    # filters.get('kind') == 'name'. domain_class=CUSTOM_DOMAIN,
    # takeover=not_dark and any paas_zone value each exclude every one of
    # this fixture set's 2 IP-keyed rows (they are all domain_class=
    # IP_LITERAL, paas_zone=NULL, takeover_code=ip_na) just as completely as
    # kind=name does - the old code kept claiming those rows "appear in the
    # default view below" regardless. This drives every value of every one
    # of the 11 select axes (FILTER_KEYS minus the free-text `host` field)
    # and requires the caveat's clause to be the excluded variant if and
    # only if the direct DB count of surviving IP-keyed rows is zero.
    now = "2026-08-18T00:00:00+00:00"
    axis_values = {
        "mcp_confidence": targets._MCP_CONFIDENCE_OPTIONS,
        "mcp_state": targets._MCP_STATE_OPTIONS,
        "last_seen_source": targets._LAST_SEEN_SOURCE_OPTIONS,
        "takeover": tuple(targets.TAKEOVER_LABELS),
        "kind": targets._KIND_OPTIONS,
        "last_seen_live": tuple(targets._LAST_SEEN_LIVE_RANGES) + ("never",),
        "domain_class": classify.DOMAIN_CLASSES,
        "paas_zone": ("workers.dev", "azurecontainerapps.io"),
        "arm": ("registry", "censys+censys_web+registry+shodan"),
        "snapshot": ("analysis_snapshot_d06_registry", "analysis_snapshot_d09"),
        "dark_reach": tuple(v for v, _ in targets._DARK_REACH_OPTIONS),
        "review": targets._REVIEW_STATE_ORDER,
    }
    assert set(axis_values) == set(targets.FILTER_KEYS) - {"host"}, (
        "this test must drive every select axis, not a subset"
    )

    saw_excluded = saw_included = False
    for key, values in axis_values.items():
        for value in values:
            expected_count = _direct_ip_survivor_count(combined_conn, key, value, now)
            body = targets.render_body(combined_conn, f"{key}={value}", now=now)
            excluded = "excluded from the view below by the active filter" in body
            included = "appear in the default view below like any other host row" in body
            assert excluded != included, (key, value, "caveat must state exactly one variant")
            if expected_count == 0:
                assert excluded, f"{key}={value}: 0 IP rows survive but caveat still claims inclusion"
                saw_excluded = True
            else:
                assert included, f"{key}={value}: {expected_count} IP rows survive but caveat claims exclusion"
                saw_included = True

    # Sanity: the fixture combination must actually exercise both branches,
    # or this test would pass even if the flip were hardcoded either way.
    assert saw_excluded and saw_included


# --- RV03: a filter axis with fewer than 2 distinct loaded values doesn't render ---

def test_arm_and_snapshot_controls_are_absent_when_only_one_value_is_loaded(tmp_path):
    # analysis_snapshot_d06_web is a single-run load: a single snapshot/arm
    # load gives `arm`/`snapshot` exactly one distinct value each - the two
    # DB-distinct-backed axes RV03 covers - and neither can narrow anything
    # on this fixture.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web"), db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        body = targets.render_body(conn2, "", now=NOW)
        assert 'name="arm"' not in body
        assert 'name="snapshot"' not in body
        # A general data-driven rule, not a special case: every OTHER select
        # axis (backed by a fixed enum, never suppressed by this rule) is
        # still present on the same render.
        assert 'name="mcp_confidence"' in body
        assert 'name="kind"' in body
    finally:
        conn2.close()


def test_a_stale_bookmarked_value_for_a_suppressed_axis_is_dropped_and_named(tmp_path):
    # RV03 requirement 3: a query string naming a value for a suppressed
    # axis must not apply it - and must report the drop by naming the axis,
    # the same way an unrecognised value already is - even though "registry"
    # is a perfectly real arm value elsewhere (analysis_snapshot_d06_registry);
    # it is not usable here because this census has no second distinct value.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web"), db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        unfiltered_total = targets.query_targets(conn2, {}, now=NOW)[1]
        body = targets.render_body(conn2, "arm=registry", now=NOW)
        unescaped = html.unescape(body)
        assert "arm" in unescaped
        assert "dropped" in unescaped
        assert "registry" in unescaped
        assert f"{unfiltered_total} host row" in unescaped
        # Not carried into a link a reader would re-follow.
        assert "arm=registry" not in body
    finally:
        conn2.close()


def test_checked_at_caveat_names_the_never_in_scope_reason(conn):
    # D46/D56: 5 of this fixture's 8 host rows have no stage-4 verdict at
    # all - the other 3 do carry a verdict, and this fixture's own
    # verdicts.json stamps checked_at on all of them. Of those 5, 4 are
    # genuinely live hosts out of scope (not_dark) and 1 is the IP-keyed row
    # (203.0.113.9, ip_na) - the Takeover column's own two different labels
    # for those rows, so the caveat must not lump them under one label.
    body = targets.render_body(conn, "", now=NOW)
    assert "Checked is blank for 5 of 8 rows" in body
    assert "4 were never in scope for a stage-4 verdict" in body
    assert "the Takeover column reads “not dark”" in body
    assert "1 are IP-keyed rows, out of scope for a domain takeover verdict" in body
    assert "the Takeover column reads “n/a — kind=ip”" in body


def test_checked_at_caveat_splits_out_the_never_checked_bucket(combined_conn):
    # D56: a wide-dark host that stage 4 has simply never judged yet
    # (dark-narrow.example.com, dark-wide.example.io - both NO_DNS/
    # DEAD_A_RECORD with an empty 04_verdicts.json) is a coverage gap, not a
    # scope decision - it must never be described with the same "(not dark)"
    # label the column uses for a live host that was correctly never sent to
    # stage 4.
    body = targets.render_body(combined_conn, "", now=NOW)
    assert "2 are still wide-dark and have not been judged by stage 4 at all yet" in body
    assert "the Takeover column reads “never checked”" in body


def test_checked_at_caveat_buckets_sum_to_the_blank_total(combined_conn):
    total, present, not_dark, never_checked, ip_na, unstamped = combined_conn.execute(
        targets.CHECKED_AT_COVERAGE_SQL
    ).fetchone()
    assert not_dark + never_checked + ip_na + unstamped == total - present


def test_checked_at_caveat_names_the_unstamped_reason_when_a_verdict_predates_the_field(tmp_path):
    # A verdict that exists but was written before checked_at landed
    # upstream (this fixture's verdicts.json carries no checked_at key at
    # all) is a DIFFERENT reason for a blank cell than "never checked" -
    # both must be named, never collapsed into one vague caveat.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(os.path.join(HERE, "fixtures", "analysis_snapshot"), db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        caveat = targets._checked_at_caveat(conn2)
        assert "DO carry a stage-4 verdict" in caveat
        assert "hasn't landed" in caveat
    finally:
        conn2.close()


def test_checked_at_caveat_is_empty_when_every_row_is_stamped():
    class _FakeConn:
        def execute(self, sql, *a):
            class _R:
                def fetchone(self):
                    return (10, 10, 0, 0, 0, 0)
            return _R()

    assert targets._checked_at_caveat(_FakeConn()) == ""


# --- dark reachability caveat (D47) --------------------------------------------

FIXTURE_D47 = os.path.join(HERE, "fixtures", "analysis_snapshot_d47_rollup")


@pytest.fixture
def d47_conn(tmp_path):
    db_path = str(tmp_path / "d47.sqlite")
    load.load_snapshot(FIXTURE_D47, db_path)
    c = sqlite3.connect(db_path)
    yield c
    c.close()


def test_dark_reachability_names_the_gap_and_its_size(d47_conn):
    # This fixture's wide-dark names (NO_DNS/DANGLING_CNAME/DEAD_A_RECORD, at
    # the true port grain over `inventory`) are hidden-dark.example (dark on
    # :8080, alive on the rollup's representative :443) and
    # plain-dark.example (single port, dark, always reachable). Only the
    # latter is visible through inventory_host_derived's host-grain rollup.
    stats = targets._dark_reachability(d47_conn)
    assert stats == {"wide_dark_names": 2, "reachable": 1, "hidden": 1}
    caveat = targets._dark_reachability_caveat(d47_conn)
    assert "1 of the funnel's 2 wide-dark names" in caveat
    assert "other 1" in caveat


def test_dark_reachability_caveat_appears_in_rendered_body(d47_conn):
    body = targets.render_body(d47_conn, "", now=NOW)
    assert "wide-dark names as dark" in body


def test_dark_reachability_caveat_is_empty_when_every_dark_name_is_reachable(conn):
    # The D09 fixture's dark hosts (dark1.example, dark2.example) are each
    # single-port, so the host-grain rollup shows them dark exactly like the
    # port grain does - no gap to name.
    assert targets._dark_reachability_caveat(conn) == ""


def test_no_count_anywhere_in_this_caveat_is_a_string_literal():
    # Source-level guard: the raw (unformatted) caveat template must carry
    # only format placeholders where a count goes, never a baked-in number -
    # this is exactly how "1,608 / 1,072 / 305" survived a fixture-set
    # change untouched (D24).
    stripped = re.sub(r"\{[^}]*\}", "", targets._EMPTY_DATE_CAVEAT)
    assert not re.search(r"\d{2,}", stripped)


def test_displayed_count_in_rendered_body_matches_the_query_total(conn):
    body = targets.render_body(conn, "mcp_confidence=CONFIRMED", now=NOW)
    _, total = targets.query_targets(conn, {"mcp_confidence": "CONFIRMED"}, now=NOW)
    assert f"{total} host row" in body


# --- D49: probe_target_total must be the port grain, counted at the port grain --

def test_probe_target_total_matches_an_independent_port_grain_count_for_every_filter_value(combined_conn):
    # Ground truth derived directly from `inventory_derived` by a query
    # `probe_target_total` never runs itself, over every value any of the
    # three axes actually takes on this fixture set. RV08 swaps access for
    # mcp_state (its replacement as a /targets filter axis) - this fixture
    # combination carries 4 mcp_confidence + 7 mcp_state + 4 arm values, not
    # the 4/4/4 access gave D49, since mcp_state is the full 11-state
    # taxonomy rather than the 4-value access axis. Exercises filters under
    # an active filter, not just the default view (D49's own trap: the
    # unfiltered page agreed by construction).
    conn = combined_conn
    ground_truth = {}
    for key in ("mcp_confidence", "mcp_state", "arm"):
        for (value,) in conn.execute(
            f"SELECT DISTINCT {key} FROM inventory_derived WHERE {key} IS NOT NULL"
        ).fetchall():
            ground_truth[(key, value)] = conn.execute(
                f"SELECT COUNT(*) FROM inventory_derived WHERE {key} = ?", (value,)
            ).fetchone()[0]

    assert len(ground_truth) == 15
    for (key, value), expected in ground_truth.items():
        got = targets.probe_target_total(conn, {key: value}, NOW)
        assert got == expected, (key, value, got, expected)


def test_probe_target_total_reconciles_with_funnels_own_confidence_and_state_bands(combined_conn):
    # The cross-route check D49 requires: /targets' port-grain figure under
    # a filter must equal /funnel's own figure for the same label - not just
    # on the default/unfiltered view. RV08: /targets no longer offers an
    # access axis, so the reconciliation runs over mcp_state instead
    # (funnel's own per-tier mcp_state breakdown, RV04's confidence_state_
    # breakdown, flattened across every tier).
    conn = combined_conn
    header = funnel.header_counts(conn)
    conf_bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    assert set(conf_bands) == {"CONFIRMED", "PROBABLE", "INDICATED", "NONE"}
    for band, counts in conf_bands.items():
        assert targets.probe_target_total(conn, {"mcp_confidence": band}, NOW) == counts["probe_targets"]

    state_breakdown = funnel.confidence_state_breakdown(conn, conf_bands)
    state_targets = {}
    for states in state_breakdown.values():
        state_targets.update(states)
    assert state_targets  # this fixture combination must exercise at least one state
    for state, expected in state_targets.items():
        assert targets.probe_target_total(conn, {"mcp_state": state}, NOW) == expected


def test_probe_target_total_reconciles_with_funnels_own_per_arm_composition(combined_conn):
    conn = combined_conn
    by_arm = {}
    for row in funnel.composition(conn):
        by_arm[row["arm"]] = by_arm.get(row["arm"], 0) + row["targets"]
    assert len(by_arm) == 4
    for arm, expected in by_arm.items():
        assert targets.probe_target_total(conn, {"arm": arm}, NOW) == expected


def test_old_sum_port_count_formula_would_have_diverged_from_the_correct_total(combined_conn):
    # D49's actual bug, reproduced directly: SUM(port_count) over the
    # matching HOST rows sums ALL of a matching host's ports, including
    # ports that don't themselves match the filter. multi.example carries
    # one CONFIRMED port and one NONE port on this fixture set, so the old
    # host-grain sum double-counted it into the NONE total. Proves the fix
    # is not vacuous here - the two formulas genuinely disagree - and pins
    # the exact old (wrong) figure so a regression back to it is caught.
    conn = combined_conn
    base = targets._select_sql()
    where_sql, params = targets._apply_filters({"mcp_confidence": "NONE"}, NOW)
    old_buggy_total = conn.execute(
        f"SELECT COALESCE(SUM(port_count), 0) FROM ({base}){where_sql}", params
    ).fetchone()[0]
    correct_total = targets.probe_target_total(conn, {"mcp_confidence": "NONE"}, NOW)
    assert old_buggy_total == 9
    assert correct_total == 10
    assert old_buggy_total != correct_total


def test_render_body_count_line_names_both_grains(combined_conn):
    body = targets.render_body(combined_conn, "mcp_confidence=NONE", now=NOW)
    assert "host grain" in body
    assert "port grain" in body


def test_targets_and_funnel_routes_agree_on_the_confirmed_probe_target_figure_over_http(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl both live routes under the
    # same filter/band and compare the numbers actually printed, not the
    # internal functions in isolation.
    db_path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE, FIXTURE_EXTRA):
        load.load_snapshot(fixture, db_path)
    srv = _running_server(db_path)
    try:
        status, targets_body = _get(srv, "/targets?mcp_confidence=NONE")
        assert status == 200
        targets_match = re.search(
            r"&middot; ([\d,]+) probe targets? \(host row = host grain, "
            r"probe target = port grain", targets_body,
        )
        assert targets_match, targets_body

        status, funnel_body = _get(srv, "/funnel")
        assert status == 200
        # D67: the band no longer prints "N hosts <small>/ M probe targets"
        # (an impossible single-population reading on four real bands) - the
        # host figure and target figure are two different classes at two
        # different grains now, each on its own line.
        funnel_match = re.search(
            r'<div class="k">None</div><div class="v">[\d,]+ hosts '
            r'<small>host grain[^<]*</small><br>([\d,]+) probe targets '
            r'<small>port grain', funnel_body,
        )
        assert funnel_match, funnel_body

        assert targets_match.group(1) == funnel_match.group(1) == "10"
    finally:
        srv.shutdown()
        srv.server_close()


# --- D68: 'N host rows' / 'M probe targets' apply the active filter
# independently at each grain, so neither figure contains the other - the
# count line must say so whenever the gap is nonzero -------------------------

def _ground_truth_orphans_hidden(conn, filters):
    """Independent of `targets.probe_target_orphans_and_hidden`: builds the
    host-grain and port-grain filtered host sets with `_apply_filters` (the
    shared filter builder the D49 tests above already exercise directly),
    then counts the mismatch with plain Python set membership rather than
    the production function's own SQL."""
    where_sql, params = targets._apply_filters(filters, NOW)
    host_ids = {
        r[0] for r in conn.execute(
            f"SELECT DISTINCT host FROM ({targets._select_sql()}){where_sql}", params
        ).fetchall()
    }
    port_hosts = [
        r[0] for r in conn.execute(
            f"SELECT host FROM ({targets._port_select_sql()}){where_sql}", params
        ).fetchall()
    ]
    orphans = sum(1 for h in port_hosts if h not in host_ids)
    if host_ids:
        placeholders = ",".join("?" * len(host_ids))
        total_ports_listed = conn.execute(
            f"SELECT COUNT(*) FROM inventory_derived WHERE host IN ({placeholders})",
            list(host_ids),
        ).fetchone()[0]
    else:
        total_ports_listed = 0
    matched_ports_listed = sum(1 for h in port_hosts if h in host_ids)
    hidden = total_ports_listed - matched_ports_listed
    return orphans, hidden


def test_count_line_states_the_grain_gap_for_every_filter_value_where_it_is_nonzero(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    # D99 verifier fail: across all 12 filter axes x every fixture value, no
    # case produced BOTH orphans>0 AND hidden>0 - the two-sided branch (the
    # story's own contrast example, access=OPEN) never ran under regression
    # coverage. FIXTURE_D99_TWO_SIDED adds exactly that: one host whose
    # representative port loses to a stronger AUTH_GATED port while its own
    # losing port is OPEN (an access=OPEN orphan), and a second host whose
    # representative port IS OPEN but carries a second, UNREACHED port (an
    # access=OPEN hidden) - both nonzero under the same filter value.
    # RV08: access is retired as a /targets filter axis (mcp_state replaces
    # it) - the fixture now carries a THIRD host so the same two-sided shape
    # survives under mcp_state=MCP_OPEN_UNCONFIRMED alone (see the fixture's
    # own MANIFEST.json for the exact mechanics).
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE, FIXTURE_EXTRA, FIXTURE_D99_TWO_SIDED):
        load.load_snapshot(fixture, db_path)

    # Ground truth computed and the connection closed BEFORE the server
    # opens its own, matching test_every_enum_token_...'s own precedent -
    # never a concurrent writer/reader race on the same sqlite file.
    check_conn = sqlite3.connect(db_path)
    inventory.ensure_views(check_conn)
    derive.ensure_view(check_conn)
    ground_truth = {}
    for key in (
        "mcp_confidence", "mcp_state", "last_seen_source",
        "arm", "snapshot", "domain_class", "paas_zone", "kind",
    ):
        for (value,) in check_conn.execute(
            f"SELECT DISTINCT {key} FROM inventory_derived WHERE {key} IS NOT NULL"
        ).fetchall():
            ground_truth[(key, value)] = _ground_truth_orphans_hidden(check_conn, {key: value})
    for takeover_value in targets.TAKEOVER_LABELS:
        ground_truth[("takeover", takeover_value)] = _ground_truth_orphans_hidden(
            check_conn, {"takeover": takeover_value}
        )
    # D68 verifier fail: last_seen_live (the 12th filter dropdown - "24h" /
    # "3d" / "never", AC2's own must-fail-today example) and the host
    # substring box were never exercised. last_seen_live's ranges are
    # relative to `now`, so _ground_truth_orphans_hidden is fed the same NOW
    # this whole test anchors on, matching _apply_filters' own contract.
    for last_seen_live_value in tuple(targets._LAST_SEEN_LIVE_RANGES) + ("never",):
        ground_truth[("last_seen_live", last_seen_live_value)] = _ground_truth_orphans_hidden(
            check_conn, {"last_seen_live": last_seen_live_value}
        )
    # "every value" of a free-text box means every value it can actually take
    # on this data - each distinct host, used as its own substring (matches
    # itself, and any other host whose name contains it).
    for (host_value,) in check_conn.execute(
        "SELECT DISTINCT host FROM inventory_derived WHERE host IS NOT NULL"
    ).fetchall():
        ground_truth[("host", host_value)] = _ground_truth_orphans_hidden(
            check_conn, {"host": host_value}
        )
    # D92: the 12th select axis added for the dark-reachability caveat's
    # hand-off - same treatment as every other enum axis above.
    for dark_reach_value, _label in targets._DARK_REACH_OPTIONS:
        ground_truth[("dark_reach", dark_reach_value)] = _ground_truth_orphans_hidden(
            check_conn, {"dark_reach": dark_reach_value}
        )
    # RV23: the 13th select axis - review is a CASE over verdict_review, not
    # a plain column equality, so it's driven the same way `takeover` is
    # above rather than folded into the plain-equality loop.
    for review_value in targets._REVIEW_STATE_ORDER:
        ground_truth[("review", review_value)] = _ground_truth_orphans_hidden(
            check_conn, {"review": review_value}
        )
    check_conn.close()

    assert len(ground_truth) >= 12  # the story's own "all 12 filter dropdowns"
    tested_keys = {key for key, _ in ground_truth}
    assert tested_keys == set(targets.FILTER_KEYS), tested_keys ^ set(targets.FILTER_KEYS)

    nonzero_cases = {k: v for k, v in ground_truth.items() if v[0] or v[1]}
    # Must not be vacuous - some real filter value on this fixture set must
    # actually produce a nonzero gap, or every assertion below is skipped.
    assert nonzero_cases, ground_truth

    srv = _running_server(db_path)
    try:
        for (key, value), (orphans, hidden) in ground_truth.items():
            status, body = _get(srv, f"/targets?{key}={value}")
            assert status == 200
            # D99: the "neither contains the other" phrase is a two-sided
            # claim - it must render only when BOTH counts are nonzero. A
            # one-sided gap gets a one-sided clause naming just that count.
            if orphans and hidden:
                assert "Neither figure contains the other" in body, (key, value, body)
                assert (
                    f"{orphans:,} of the probe targets belong to a host absent from"
                    in body
                ), (key, value, body)
                assert (
                    f"and {hidden:,} ports of those listed hosts are excluded"
                    in body
                ), (key, value, body)
            elif orphans:
                assert "Neither figure contains the other" not in body, (key, value, body)
                assert (
                    f"{orphans:,} of the probe targets belong to a host absent from"
                    in body
                ), (key, value, body)
            elif hidden:
                assert "Neither figure contains the other" not in body, (key, value, body)
                assert (
                    f"{hidden:,} ports of those listed hosts are excluded from the "
                    "probe-target count"
                    in body
                ), (key, value, body)
            else:
                assert "Neither figure contains the other" not in body, (key, value, body)

        # The unfiltered render's own gap is zero by construction - the note
        # must not appear there, so an implementation that always prints it
        # (satisfying the filtered cases vacuously) is still caught.
        status, unfiltered_body = _get(srv, "/targets")
        assert status == 200
        assert "Neither figure contains the other" not in unfiltered_body
    finally:
        srv.shutdown()
        srv.server_close()


def test_probe_target_orphans_and_hidden_matches_the_stated_bug_shape(combined_conn):
    # D49's own trap reproduced for D68: multi.example has a CONFIRMED port
    # and a NONE port. Under mcp_confidence=NONE, multi.example's host-grain
    # row is CONFIRMED (its representative port wins on strength), so it is
    # ABSENT from the host-grain NONE result while its NONE port still
    # matches the port-grain filter - exactly the "orphan" shape the story
    # names. Pins the mechanism, not just presence of nonzero numbers.
    conn = combined_conn
    result = targets.probe_target_orphans_and_hidden(conn, {"mcp_confidence": "NONE"}, NOW)
    assert result["orphans"] >= 1
    rows, _ = targets.query_targets(conn, {"mcp_confidence": "CONFIRMED"}, now=NOW)
    assert "multi.example" in _hosts(rows)  # confirms multi.example's rollup is CONFIRMED
    rows_none, _ = targets.query_targets(conn, {"mcp_confidence": "NONE"}, now=NOW)
    assert "multi.example" not in _hosts(rows_none)  # so it's absent from the NONE host list


# --- server wiring -------------------------------------------------------------

def _running_server(db_path):
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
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


def test_targets_route_rejects_python_only_page_syntax_over_http(tmp_path):
    # D83 acceptance criterion, verified against rendered bytes over a live
    # HTTP route (not the pure function): ?page=5_0, ?page=+5 and an
    # Arabic-Indic page value must each render the SAME named rejection note
    # ?page=abc already produces, showing page 1 - not page 50/5.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        status_abc, body_abc = _get(srv, "/targets?page=abc")
        assert status_abc == 200
        note_abc = "isn't a number" in html.unescape(body_abc)
        assert note_abc
        for raw in ("5_0", "%2B5", "%D9%A5"):  # '+5' and Arabic-Indic '5' url-encoded
            status, body = _get(srv, f"/targets?page={raw}")
            assert status == 200
            unescaped = html.unescape(body)
            assert "isn't a number" in unescaped
            assert "dark1.example" in body  # page 1's rows, never page 50's

        status_ps, body_ps = _get(srv, "/targets?page_size=5_0")
        assert status_ps == 200
        assert "isn't a number" in html.unescape(body_ps)
    finally:
        srv.shutdown()


def test_targets_route_rejects_unknown_expand_values_over_http(tmp_path):
    # D109 acceptance criterion, verified against rendered bytes over a live
    # HTTP route: an expand value naming no host on the requested page must
    # be echoed back in a named note and must appear in ZERO href attributes
    # (growth-by-propagation, the story's own measured defect, is the thing
    # this guards against).
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        for raw, echoed in (
            ("zzz-not-a-host.invalid", "zzz-not-a-host.invalid"),
            ("%25", "%"),
            ("nonexistent,alsonone", "alsonone,nonexistent"),
        ):
            status, body = _get(srv, f"/targets?expand={raw}&page=1&page_size=50")
            assert status == 200
            unescaped = html.unescape(body)
            assert f"'{echoed}' isn't a host on this page" in unescaped
            hrefs = re.findall(r'href="\?([^"]*)"', body)
            for token in echoed.split(","):
                assert not any(token in h for h in hrefs)
    finally:
        srv.shutdown()
        srv.server_close()


def test_targets_route_applies_query_string_filters_end_to_end(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)  # no manual ensure_views/ensure_view call
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?kind=ip")
        assert status == 200
        assert "203.0.113.9" in body
        assert "gated.example" not in body
        # D42: "kind=ip" is now a pill inside the n/a cell, not bare text.
        assert 'n/a — <span class="pill m">kind=ip</span>' in body
    finally:
        srv.shutdown()
        srv.server_close()


# --- D31: pager + host search + per-port evidence, over the live route --------

def test_targets_route_host_search_and_pager_end_to_end(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?host=multi")
        assert status == 200
        assert "multi.example" in body
        assert "gated.example" not in body
        assert "showing 1-1 of 1" in body

        status, body = _get(srv, "/targets?page_size=3&page=2")
        assert status == 200
        assert "showing 4-6 of 8" in body

        status, body = _get(srv, "/targets?host=%27+OR+%271%27%3D%271")
        assert status == 200
        assert "showing 0-0 of 0" in body

        status, body = _get(srv, "/targets?expand=multi.example")
        assert status == 200
        assert "<code>/mcp</code>" in body
        assert "<code>/status</code>" in body
    finally:
        srv.shutdown()
        srv.server_close()


# --- D29: a malformed query string must render a page, never drop the connection ---

def test_parse_page_falls_back_to_1_on_a_non_numeric_value():
    page, note = targets._parse_page("abc")
    assert page == 1
    assert note is not None and "abc" in note


def test_parse_page_clamps_a_negative_value_to_1():
    page, note = targets._parse_page("-1")
    assert page == 1
    assert note is not None


def test_parse_page_accepts_a_missing_value_silently():
    page, note = targets._parse_page(None)
    assert (page, note) == (1, None)


def test_parse_page_accepts_a_valid_value_silently():
    page, note = targets._parse_page("2")
    assert (page, note) == (2, None)


def test_parse_page_rejects_python_only_int_syntax_the_ui_cannot_emit():
    # D57: bare int() accepts digit-group underscores, any Unicode decimal
    # digit (not just ASCII 0-9), and a leading '+' - none of which an HTML
    # form or a typed URL can ever produce, so accepting them only widens
    # the parser past what it's actually defending.
    assert targets._parse_page("5_0") == (1, "page '5_0' isn't a number — showing page 1.")
    assert targets._parse_page("٥")[0] == 1  # Arabic-Indic digit five
    assert targets._parse_page("+5") == (1, "page '+5' isn't a number — showing page 1.")
    # Still correctly rejected (never accidentally let through by the fix).
    assert targets._parse_page("1.5")[0] == 1
    assert targets._parse_page("0x10")[0] == 1


def test_parse_page_size_rejects_python_only_int_syntax_the_ui_cannot_emit():
    # D83: carved out of D57/D57's own fix only touched _parse_page - this
    # sibling parser still did a bare int(raw), accepting the same
    # UI-unreachable syntaxes.
    default = targets.DEFAULT_PAGE_SIZE
    size, note = targets._parse_page_size("5_0", default)
    assert (size, note) == (default, f"page_size '5_0' isn't a number — showing {default}.")
    size, note = targets._parse_page_size("+5", default)
    assert (size, note) == (default, f"page_size '+5' isn't a number — showing {default}.")
    assert targets._parse_page_size("٥", default)[0] == default  # Arabic-Indic digit five
    # Still correctly rejected (never accidentally let through by the fix).
    assert targets._parse_page_size("1.5", default)[0] == default
    assert targets._parse_page_size("0x10", default)[0] == default


def test_render_body_with_non_numeric_page_renders_page_1_not_an_exception(conn):
    body = targets.render_body(conn, "page=abc", now=NOW)
    assert "isn't a number" in html.unescape(body)
    assert "dark1.example" in body  # page 1's rows still rendered


def test_render_body_with_out_of_range_page_says_so_and_links_back(conn):
    body = targets.render_body(conn, "page=999999", now=NOW)
    assert "No rows on this page" in body
    assert "Back to page 1" in body
    # The count above the table must still show the real total, not zero.
    assert "8 host rows under the active filter" in body


def test_render_body_with_malformed_filter_value_says_so_and_drops_the_filter(conn):
    # D54: this used to assert "0 host rows under the active filter" - the
    # defect itself (a typo read as "nothing matches" instead of "unknown
    # value, ignored"). The filter must be DROPPED, not silently applied, so
    # the full unfiltered total (8) renders, with a note naming the typo.
    body = targets.render_body(conn, "mcp_confidence=not-a-real-tier", now=NOW)
    assert "8 host rows under the active filter" in body
    assert "not-a-real-tier" in html.unescape(body)
    assert "isn't a known MCP confidence value" in html.unescape(body)


# D54: every enum filter must reject a value outside its own known set the
# same way - drop it, say so, never apply it as a WHERE clause nothing
# matches (the old defect) NOR silently skip the WHERE clause and return
# everything (last_seen_live's old defect - see the module's
# _LAST_SEEN_LIVE_RANGES handling before this story). Values chosen here are
# guaranteed absent from the D09 fixture's own data (arm/snapshot checked
# above in this file).
_ENUM_FILTER_BOGUS = {
    "mcp_confidence": "not-a-real-tier",
    "mcp_state": "not-a-real-state",
    "last_seen_source": "not-a-real-source",
    "takeover": "not-a-real-code",
    "arm": "not-a-real-arm",
    "snapshot": "not-a-real-snapshot",
    "domain_class": "not-a-real-class",
    "kind": "not-a-real-kind",
    "last_seen_live": "not-a-real-range",
}


@pytest.mark.parametrize("key,bogus", sorted(_ENUM_FILTER_BOGUS.items()))
def test_every_enum_filter_rejects_a_bogus_value_and_drops_it_from_links(conn, key, bogus):
    body = targets.render_body(conn, f"{key}={bogus}", now=NOW)
    # Named in a rejection note...
    assert bogus in html.unescape(body)
    # ...but never applied as the filter (the full total still renders)...
    assert "8 host rows under the active filter" in body
    # ...and never carried into a pager/toggle link for a reader to silently
    # re-submit.
    assert f"{key}={bogus}" not in body


def test_render_body_with_a_valid_snapshot_value_filters_normally_with_no_note(conn):
    body = targets.render_body(conn, "snapshot=analysis_snapshot_d09", now=NOW)
    assert "isn't a known snapshot" not in html.unescape(body)
    assert "8 host rows under the active filter" in body


# --- D54: an unfiltered zero-row result explains itself, naming the filter --

def test_render_body_with_a_filter_combination_matching_nothing_names_the_filters(conn):
    # MCP_PRESENT_UNREACHED (stale.example, INDICATED) never coincides with
    # mcp_confidence=CONFIRMED on this fixture.
    body = targets.render_body(conn, "mcp_confidence=CONFIRMED&mcp_state=MCP_PRESENT_UNREACHED", now=NOW)
    unescaped = html.unescape(body)
    assert "No rows match the active filter" in unescaped
    assert "mcp_confidence=CONFIRMED" in unescaped
    assert "mcp_state=MCP_PRESENT_UNREACHED" in unescaped


# --- RV10: multi-select on mcp_state / takeover / arm ------------------------
# Only these three axes are multi-select (the user's dashboard-review
# decision) - every other axis on this page keeps _validate_choice's
# single-value behaviour, unchanged by this story.

def test_multiselect_ors_within_one_axis_and_ands_across_two_axes(combined_conn):
    # On the 4-fixture combined census: MCP_AUTH_PROTECTED=3 rows,
    # MCP_OPEN=8 rows, no overlap (a host-grain row carries exactly one
    # mcp_state) - the union must be exactly 11, matching a direct query,
    # and the exact same row set as the two single-value queries combined.
    conn = combined_conn
    rows_a, total_a = targets.query_targets(conn, {"mcp_state": "MCP_AUTH_PROTECTED"}, page_size=1000, now=NOW)
    rows_b, total_b = targets.query_targets(conn, {"mcp_state": "MCP_OPEN"}, page_size=1000, now=NOW)
    assert (total_a, total_b) == (3, 8)
    rows_union, total_union = targets.query_targets(
        conn, {"mcp_state": ("MCP_AUTH_PROTECTED", "MCP_OPEN")}, page_size=1000, now=NOW
    )
    direct = conn.execute(
        f"SELECT COUNT(*) FROM ({targets._select_sql()}) "
        "WHERE mcp_state IN ('MCP_AUTH_PROTECTED', 'MCP_OPEN')"
    ).fetchone()[0]
    assert total_union == direct == total_a + total_b == 11
    assert {r["target_id"] for r in rows_union} == (
        {r["target_id"] for r in rows_a} | {r["target_id"] for r in rows_b}
    )

    # AND across axes: adding arm=registry on top of the same two-value
    # mcp_state selection narrows to exactly the intersection (measured: 5
    # of the 11 rows above are the `registry` arm).
    _, total_intersection = targets.query_targets(
        conn,
        {"mcp_state": ("MCP_AUTH_PROTECTED", "MCP_OPEN"), "arm": "registry"},
        page_size=1000, now=NOW,
    )
    direct_intersection = conn.execute(
        f"SELECT COUNT(*) FROM ({targets._select_sql()}) "
        "WHERE mcp_state IN ('MCP_AUTH_PROTECTED', 'MCP_OPEN') AND arm = 'registry'"
    ).fetchone()[0]
    assert total_intersection == direct_intersection == 5


def test_multiselect_via_a_real_repeated_query_string_over_http(tmp_path):
    # The actual wire format a <select multiple> GET form submits: the same
    # key twice. Proves the whole path - query string -> render_body ->
    # query_targets - not just the pure function called with a pre-built
    # tuple.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?mcp_state=MCP_OPEN&mcp_state=MCP_AUTH_PROTECTED")
        assert status == 200
        # D09 fixture: MCP_OPEN=2, MCP_AUTH_PROTECTED=1, no overlap -> 3.
        assert "showing 1-3 of 3" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_multiselect_axis_with_nothing_selected_is_unconstrained(combined_conn):
    conn = combined_conn
    _, total_unfiltered = targets.query_targets(conn, {}, now=NOW)
    _, total_empty_tuple = targets.query_targets(conn, {"mcp_state": ()}, now=NOW)
    assert total_unfiltered == total_empty_tuple
    # A query string with the key present but blank drops it entirely
    # (parse_qsl's own keep_blank_values=False) - same as never sending it.
    body = targets.render_body(conn, "mcp_state=", now=NOW)
    assert f"{total_unfiltered} host row" in body


def test_two_unrecognised_multiselect_values_are_both_named_and_dropped(conn):
    # AC3: a two-value drop must name BOTH values, not just the first -
    # the actual defect this story exists to fix (the single-value
    # _validate_choice would have silently reported only 'not-a-real-1').
    body = targets.render_body(conn, "mcp_state=not-a-real-1&mcp_state=not-a-real-2", now=NOW)
    unescaped = html.unescape(body)
    assert "not-a-real-1" in unescaped
    assert "not-a-real-2" in unescaped
    assert "8 host rows under the active filter" in unescaped
    # Never carried into a link a reader would re-follow.
    assert "mcp_state=not-a-real-1" not in body
    assert "mcp_state=not-a-real-2" not in body


def test_zero_row_caveat_names_both_selected_values_of_a_multiselect_axis(combined_conn):
    # AC5: the "no rows match" caveat must reason about the whole selected
    # SET, not one value - MCP_OPEN_UNCONFIRMED (PROBABLE) and
    # MCP_PRESENT_UNREACHED (INDICATED) never coincide with
    # mcp_confidence=CONFIRMED on this fixture set.
    conn = combined_conn
    body = targets.render_body(
        conn,
        "mcp_confidence=CONFIRMED&mcp_state=MCP_OPEN_UNCONFIRMED&mcp_state=MCP_PRESENT_UNREACHED",
        now=NOW,
    )
    unescaped = html.unescape(body)
    assert "No rows match the active filter" in unescaped
    assert "mcp_confidence=CONFIRMED" in unescaped
    assert "mcp_state in (MCP_OPEN_UNCONFIRMED, MCP_PRESENT_UNREACHED)" in unescaped


# --- RV31: checkbox groups replace the native <select multiple> -------------

def test_no_native_multiselect_remains_on_the_targets_page(conn):
    body = targets.render_body(conn, "mcp_state=MCP_OPEN&arm=host", now=NOW)
    assert "multiple" not in body
    assert re.search(r"<select[^>]*\bmultiple\b", body) is None


def test_active_filter_combination_is_named_in_words_even_when_rows_match(conn):
    # AC1: unlike the pre-RV31 caveat (which only named the filter when the
    # result set was empty), the combination must be stated on every render
    # that has an active filter - a two-value selection on one axis names
    # both values, not just "some are selected".
    body = targets.render_body(conn, "mcp_state=MCP_OPEN&mcp_state=MCP_AUTH_PROTECTED", now=NOW)
    unescaped = html.unescape(body)
    assert "showing 1-3 of 3" in unescaped
    assert "mcp_state in (MCP_OPEN, MCP_AUTH_PROTECTED)" in unescaped


def test_no_filter_states_that_plainly_in_words(conn):
    body = targets.render_body(conn, "", now=NOW)
    unescaped = html.unescape(body)
    assert "No filter applied." in unescaped


def test_clearing_an_axis_via_its_link_is_unconstrained_again(tmp_path):
    # The one-action "clear" affordance: following it must drop only that
    # axis's values and leave every other active filter untouched.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets?mcp_state=MCP_OPEN&mcp_confidence=CONFIRMED")
        assert status == 200
        m = re.search(r'<fieldset class="cbgroup"><legend>MCP state(.*?)</legend>', body, re.S)
        clear_href = re.search(r'<a class="clear" href="\?([^"]*)">clear</a>', m.group(1)).group(1)
        clear_href = html.unescape(clear_href)
        status, cleared = _get(srv, f"/targets?{clear_href}")
        assert status == 200
        assert "mcp_state" not in clear_href
        assert "mcp_confidence=CONFIRMED" in clear_href
    finally:
        srv.shutdown()
        srv.server_close()


def test_targets_page_filter_form_works_with_scripting_unavailable(conn):
    body = targets.render_body(conn, "", now=NOW)
    assert "<script" not in body
    assert '<form class="filters" method="get">' in body


def test_validate_choices_keeps_valid_values_and_names_every_dropped_one():
    kept, note = targets._validate_choices(
        ("MCP_OPEN", "bogus1", "bogus2"), targets._MCP_STATE_OPTIONS,
        "mcp_state value", "all mcp states",
    )
    assert kept == ("MCP_OPEN",)
    assert "'bogus1'" in note and "'bogus2'" in note
    assert "still filtering on 'MCP_OPEN'" in note


def test_validate_choices_falls_back_to_unconstrained_when_nothing_survives():
    kept, note = targets._validate_choices(
        ("bogus1", "bogus2"), targets._MCP_STATE_OPTIONS,
        "mcp_state value", "all mcp states",
    )
    assert kept == ()
    assert "'bogus1'" in note and "'bogus2'" in note
    assert "showing all mcp states" in note


def test_validate_choices_is_a_noop_when_every_value_is_valid():
    kept, note = targets._validate_choices(
        ("MCP_OPEN", "MCP_AUTH_PROTECTED"), targets._MCP_STATE_OPTIONS,
        "mcp_state value", "all mcp states",
    )
    assert kept == ("MCP_OPEN", "MCP_AUTH_PROTECTED")
    assert note is None


def test_apply_axis_suppression_multi_names_every_dropped_value_when_hidden():
    filters = {"arm": ("only-arm-here", "second-value")}
    renders, note = targets._apply_axis_suppression_multi(
        filters, "arm", ["only-arm-here"], "arm", "all arms"
    )
    assert renders is False
    assert filters["arm"] == ()
    assert "'only-arm-here'" in note
    assert "'second-value'" in note
    assert "were dropped" in note


def test_checkbox_group_multi_marks_every_current_value_checked():
    html_out = targets._checkbox_group_multi(
        "mcp_state", [("A", "A"), ("B", "B"), ("C", "C")], ("A", "C"), "MCP state"
    )
    assert "<select" not in html_out
    assert '<input type="checkbox" name="mcp_state" value="A" checked>' in html_out
    assert '<input type="checkbox" name="mcp_state" value="B">' in html_out
    assert '<input type="checkbox" name="mcp_state" value="C" checked>' in html_out


def test_checkbox_group_multi_renders_a_clear_link_only_when_something_is_selected():
    unselected = targets._checkbox_group_multi(
        "mcp_state", [("A", "A")], (), "MCP state", clear_href="mcp_confidence=CONFIRMED"
    )
    assert "clear" not in unselected
    selected = targets._checkbox_group_multi(
        "mcp_state", [("A", "A")], ("A",), "MCP state", clear_href="mcp_confidence=CONFIRMED"
    )
    assert '<a class="clear" href="?mcp_confidence=CONFIRMED">clear</a>' in selected


def test_clear_axis_href_drops_only_the_named_axis():
    href = targets._clear_axis_href(
        {"mcp_state": ("A", "B"), "arm": ("registry",)}, "mcp_state", 50
    )
    assert "mcp_state" not in href
    assert "arm=registry" in href
    assert "page_size=50" in href


def test_as_tuple_treats_a_bare_string_as_a_single_value_and_iterables_pass_through():
    # Every pre-RV10 caller passes {"arm": "x"}, never a tuple - `_as_tuple`
    # must keep that path byte-for-byte equivalent to a single `IN (?)`.
    assert targets._as_tuple("x") == ("x",)
    assert targets._as_tuple(("x", "y")) == ("x", "y")
    assert targets._as_tuple("") == ()
    assert targets._as_tuple(()) == ()
    assert targets._as_tuple(None) == ()


# --- D54: host LIKE wildcards must be literal, and a NUL byte is rejected ---

def test_host_filter_percent_is_literal_not_a_wildcard(conn):
    rows, total = targets.query_targets(conn, {"host": "%"}, now=NOW)
    assert total == 0


def test_host_filter_underscore_is_literal_not_a_wildcard(conn):
    rows, total = targets.query_targets(conn, {"host": "_"}, now=NOW)
    assert total == 0


def test_render_body_rejects_a_host_value_containing_a_nul_byte(conn):
    body = targets.render_body(conn, "host=a%00zzzzz", now=NOW)
    unescaped = html.unescape(body)
    assert "NUL byte" in unescaped
    assert "\x00" not in body
    # Never echoed into the search box's value attribute either.
    assert "value=\"a" not in body or "\x00" not in body


# --- D32: the domain_class filter list is a constant, not a full-union scan --

class _RecordingConnection(sqlite3.Connection):
    def execute(self, sql, *args):
        self.queries.append(sql)
        return super().execute(sql, *args)


def _recording_conn(db_path):
    c = sqlite3.connect(db_path, factory=_RecordingConnection)
    c.queries = []
    return c


def test_domain_class_options_are_classifys_constant_tuple_in_branch_order():
    # Not `assert targets._select_sql` (a function object is truthy no
    # matter what it does) - the actual claim is that query_targets still
    # calls it, so the source is checked for the call itself.
    assert "_select_sql()" in inspect.getsource(targets.query_targets)
    assert classify.DOMAIN_CLASSES == (
        "IP_LITERAL", "DYNAMIC_DNS", "PAAS_TENANT", "PROVIDER_RDNS", "CUSTOM_DOMAIN",
    )


def test_render_body_issues_no_distinct_scan_over_the_full_union(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    conn = _recording_conn(db_path)
    inventory.ensure_views(conn)
    derive.ensure_view(conn)
    conn.queries.clear()
    try:
        body = targets.render_body(conn, "", now=NOW)
    finally:
        conn.close()
    # every domain_class value must still reach the page ...
    for value in classify.DOMAIN_CLASSES:
        assert f'value="{value}"' in body
    # ... without ever asking sqlite to DISTINCT it out of the union.
    assert not any("DISTINCT domain_class" in q for q in conn.queries)
    assert not any("DISTINCT" in q and "targets AS" in q for q in conn.queries)


# --- D32: the other filter lists see values that occur only on IP rows ------

def test_filter_union_source_surfaces_a_value_seen_only_on_an_ip_keyed_row():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE inventory_host_derived (arm TEXT, snapshot TEXT)")
    conn.execute("CREATE TABLE inventory_ip_host_derived (arm TEXT, snapshot TEXT)")
    conn.execute("INSERT INTO inventory_host_derived VALUES ('censys_web', 's1')")
    conn.execute("INSERT INTO inventory_ip_host_derived VALUES ('shodan_host', 's0')")
    conn.commit()
    try:
        arm_values = targets._distinct(conn, "arm", source=targets._FILTER_UNION_SOURCE)
        snapshot_values = targets._distinct(conn, "snapshot", source=targets._FILTER_UNION_SOURCE)
    finally:
        conn.close()
    assert "shodan_host" in arm_values
    assert "s0" in snapshot_values


def test_targets_route_survives_a_non_numeric_page_end_to_end(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    srv = _running_server(db_path)
    try:
        for query in ("page=abc", "page=-1", "page=999999", "mcp_confidence=garbage"):
            status, body = _get(srv, f"/targets?{query}")
            assert status == 200, query
            assert "<html>" in body
    finally:
        srv.shutdown()
        srv.server_close()


# --- RV23: the review filter axis ------------------------------------------
#
# The committed D09 fixture already carries exactly the three review states
# this story needs, with no new fixture required: dead1.example carries a
# real stage-4 verdict (takeoverable=False) with review=True (deferred);
# dark1.example/dark2.example each carry review=False (answered); the other
# five host rows (multi/gated/stale/listed.example, the 203.0.113.9 IP row)
# were never sent to stage 4 at all (verdict_review IS NULL, out_of_scope).
# 1 + 2 + 5 = 8, the fixture's own total host-grain row count.

def test_review_deferred_selects_exactly_the_verdict_review_one_row(conn):
    rows, total = targets.query_targets(conn, {"review": "deferred"}, now=NOW)
    assert total == 1
    assert _hosts(rows) == ["dead1.example"]
    # Reconciled directly against the raw column, not just against the
    # derived CASE this story adds.
    direct = conn.execute(
        "SELECT count(*) FROM ("
        "SELECT verdict_review FROM inventory_host_derived "
        "UNION ALL SELECT verdict_review FROM inventory_ip_host_derived"
        ") WHERE verdict_review = 1"
    ).fetchone()[0]
    assert total == direct


def test_review_answered_excludes_null_verdict_review_rows(conn):
    # AC2's own failure mode: conflating "answered" with "never asked" is
    # exactly what a two-state boolean would have done.
    rows, total = targets.query_targets(conn, {"review": "answered"}, now=NOW)
    assert total == 2
    assert _hosts(rows) == ["dark1.example", "dark2.example"]
    assert all(r["verdict_review"] == 0 for r in rows)
    assert not any(r["verdict_review"] is None for r in rows)


def test_review_out_of_scope_is_every_row_with_no_stage4_verdict_at_all(conn):
    rows, total = targets.query_targets(conn, {"review": "out_of_scope"}, now=NOW)
    assert all(r["verdict_review"] is None for r in rows)
    # The three states partition the table exactly.
    deferred_total = targets.query_targets(conn, {"review": "deferred"}, now=NOW)[1]
    answered_total = targets.query_targets(conn, {"review": "answered"}, now=NOW)[1]
    unfiltered_total = targets.query_targets(conn, {}, now=NOW)[1]
    assert deferred_total + answered_total + total == unfiltered_total == 8


def test_review_unselected_is_unconstrained(conn):
    assert targets.query_targets(conn, {"review": ""}, now=NOW)[1] == \
        targets.query_targets(conn, {}, now=NOW)[1]


def test_review_unrecognised_value_is_dropped_and_named_like_every_other_axis(conn):
    unfiltered_total = targets.query_targets(conn, {}, now=NOW)[1]
    body = targets.render_body(conn, "review=bogus", now=NOW)
    unescaped = html.unescape(body)
    assert "'bogus'" in unescaped
    assert "review state" in unescaped
    assert f"{unfiltered_total} host row" in unescaped
    # Not carried into a link a reader would re-follow.
    assert "review=bogus" not in body


def test_review_control_is_absent_when_the_fixture_has_only_one_state(tmp_path):
    # analysis_snapshot_d06_web ships an empty 04_verdicts.json - every row's
    # verdict_review is NULL, so only 'out_of_scope' is a realised state and
    # RV03 says the control must not render at all.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_WEB, db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        assert targets._review_state_values(conn2) == ["out_of_scope"]
        body = targets.render_body(conn2, "", now=NOW)
        assert 'name="review"' not in body
    finally:
        conn2.close()


def test_review_stale_bookmarked_value_is_dropped_and_named_when_axis_suppressed(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_WEB, db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        unfiltered_total = targets.query_targets(conn2, {}, now=NOW)[1]
        body = targets.render_body(conn2, "review=deferred", now=NOW)
        unescaped = html.unescape(body)
        assert "review" in unescaped
        assert "dropped" in unescaped
        assert f"{unfiltered_total} host row" in unescaped
        assert "review=deferred" not in body
    finally:
        conn2.close()


def test_review_deferred_row_carries_a_deferred_badge_the_takeover_cell_alone_cannot_show(conn):
    # Before this story dead1.example (deferred) and dark2.example (a real
    # not-takeoverable verdict) were BOTH "judged, not takeoverable" - visually
    # identical, because stage 4 sets takeoverable=False on a deferral too.
    body = targets.render_body(conn, "", now=NOW)
    dead_idx = body.find("dead1.example")
    dead_row = body[dead_idx:body.find("</tr>", dead_idx)]
    assert "deferred" in dead_row
    dark2_idx = body.find("dark2.example")
    dark2_row = body[dark2_idx:body.find("</tr>", dark2_idx)]
    assert "deferred" not in dark2_row


def test_takeover_cell_html_appends_a_deferred_pill_only_when_verdict_review_is_one():
    assert "deferred" not in targets.takeover_cell_html("not_takeoverable", verdict_review=0)
    assert "deferred" not in targets.takeover_cell_html("not_takeoverable", verdict_review=None)
    assert "deferred" in targets.takeover_cell_html("not_takeoverable", verdict_review=1)
    # Never on a state other than not_takeoverable - takeoverable=False is
    # what review=True is paired with, so the badge has nowhere else to sit.
    assert "deferred" not in targets.takeover_cell_html("takeoverable", verdict_review=1)


def test_review_deferral_note_explains_the_term_in_stage4s_own_language(conn):
    body = targets.render_body(conn, "", now=NOW)
    assert "dead" in body.lower() and "a record" in body.lower()
    assert "provider fingerprint" in body
    assert "rdap" in body.lower()


def test_review_reconciliation_note_names_why_runs_and_the_census_may_differ(conn):
    body = targets.render_body(conn, "", now=NOW)
    assert "runs/" in body
    assert "review.py" in body
    assert "vintage" in body.lower()


def test_review_axis_reuses_the_same_apply_filters_clause_for_the_whole_union():
    # Direct unit coverage of _apply_filters' review branch, independent of
    # any fixture - proves all three named states compile to a distinct,
    # correctly-scoped clause.
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE t (verdict_review INTEGER)")
    db.executemany("INSERT INTO t VALUES (?)", [(1,), (0,), (None,)])
    db.commit()
    for value, expected in (("deferred", 1), ("answered", 1), ("out_of_scope", 1)):
        where_sql, params = targets._apply_filters({"review": value}, NOW)
        count = db.execute(f"SELECT count(*) FROM t{where_sql}", params).fetchone()[0]
        assert count == expected, value
    where_sql, params = targets._apply_filters({"review": ""}, NOW)
    assert db.execute(f"SELECT count(*) FROM t{where_sql}", params).fetchone()[0] == 3


# --- RV13: build_payload/render_payload split ---------------------------------

def test_render_body_is_render_payload_of_build_payload(conn):
    # AC2: the page is byte-for-byte the same whether produced the old,
    # monolithic way or via the RV13 split - render_body IS the composition,
    # not merely equivalent to it.
    payload_ = targets.build_payload(conn, "mcp_confidence=CONFIRMED", now=NOW)
    assert targets.render_payload(payload_) == targets.render_body(conn, "mcp_confidence=CONFIRMED", now=NOW)


def test_render_payload_needs_no_connection_at_all(conn):
    # AC1's own claim, made concrete: a client holding the payload can render
    # the page with zero further queries. Proven by closing the connection
    # build_payload used and rendering from the payload alone afterwards.
    payload_ = targets.build_payload(conn, "expand=multi.example", now=NOW)
    expected = targets.render_body(conn, "expand=multi.example", now=NOW)
    conn.close()
    assert targets.render_payload(payload_) == expected


def test_build_payload_carries_the_filter_state_in_force(conn):
    payload_ = targets.build_payload(conn, "mcp_confidence=CONFIRMED&kind=name", now=NOW)
    assert payload_["filters"]["mcp_confidence"] == "CONFIRMED"
    assert payload_["filters"]["kind"] == "name"
    assert payload_["persisted"] == {"mcp_confidence": "CONFIRMED", "kind": "name"}


def test_build_payload_rows_carry_the_rollup_chosen_values(conn):
    payload_ = targets.build_payload(conn, "", now=NOW)
    expected_rows, expected_total = targets.query_targets(conn, {}, now=NOW)
    assert payload_["rows"] == expected_rows
    assert payload_["total"] == expected_total


def test_build_payload_expansion_rows_match_port_rows_for_every_expanded_host(conn):
    payload_ = targets.build_payload(conn, "expand=multi.example", now=NOW)
    assert payload_["expanded"] == {"multi.example"}
    assert payload_["expansion_rows"] == {"multi.example": targets.port_rows(conn, "multi.example")}


def test_build_payload_expansion_rows_has_no_entry_for_an_unexpanded_host(conn):
    payload_ = targets.build_payload(conn, "expand=multi.example", now=NOW)
    assert "dark1.example" not in payload_["expansion_rows"]


def test_build_payload_expand_naming_an_unknown_host_is_dropped_and_noted(conn):
    payload_ = targets.build_payload(conn, "expand=zzz-not-a-host.invalid", now=NOW)
    assert payload_["expanded"] == set()
    assert payload_["expansion_rows"] == {}
    assert any("zzz-not-a-host.invalid" in n for n in payload_["notes"])


def test_build_payload_filter_options_present_for_a_multi_valued_axis(combined_conn):
    payload_ = targets.build_payload(combined_conn, "", now=NOW)
    assert "arm" in payload_["filter_options"]
    assert payload_["axis_renders"]["arm"] is True
    arm_values = {v for v, _ in payload_["filter_options"]["arm"]}
    assert len(arm_values) >= 2


def test_build_payload_filter_options_absent_when_axis_suppressed(tmp_path):
    # AC4: fewer than 2 distinct values loaded (RV03) means the axis is
    # entirely ABSENT from filter_options - never a present-but-empty list.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web"), db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        payload_ = targets.build_payload(conn2, "", now=NOW)
        assert "arm" not in payload_["filter_options"]
        assert "snapshot" not in payload_["filter_options"]
        assert payload_["axis_renders"]["arm"] is False
        assert payload_["axis_renders"]["snapshot"] is False
        # a fixed-enum axis (never DB-suppressed) is still present
        assert "mcp_confidence" in payload_["filter_options"]
        assert "kind" in payload_["filter_options"]
    finally:
        conn2.close()


def test_build_payload_stale_value_for_a_suppressed_axis_is_dropped_and_named(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web"), db_path)
    conn2 = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn2)
        derive.ensure_view(conn2)
        payload_ = targets.build_payload(conn2, "arm=registry", now=NOW)
        assert payload_["filters"]["arm"] == ()
        assert any("arm" in n and "dropped" in n for n in payload_["notes"])
    finally:
        conn2.close()


def test_build_payload_notes_are_plain_text_never_markup(conn):
    payload_ = targets.build_payload(conn, "page=abc&paas_zone=not-a-zone", now=NOW)
    for note in payload_["notes"]:
        assert "<" not in note and ">" not in note


def test_build_payload_page_and_pager_state_matches_query_targets(conn):
    payload_ = targets.build_payload(conn, "page_size=2&page=2", now=NOW)
    assert payload_["page"] == 2
    assert payload_["page_size"] == 2
    rows, total = targets.query_targets(conn, {}, page=2, page_size=2, now=NOW)
    assert payload_["rows"] == rows
    assert payload_["total"] == total
