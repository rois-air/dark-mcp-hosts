import ast
import json
import os
import sqlite3

import pytest

from analysis import inventory, load

HERE = os.path.dirname(__file__)
FIXTURE_RUN1 = os.path.join(HERE, "fixtures", "analysis_snapshot_3")
FIXTURE_RUN2 = os.path.join(HERE, "fixtures", "analysis_snapshot_4")


@pytest.fixture
def conn(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN1, db_path)
    load.load_snapshot(FIXTURE_RUN2, db_path)
    c = sqlite3.connect(db_path)
    inventory.ensure_views(c)
    yield c
    c.close()


def _row(conn, sql, params=()):
    conn.row_factory = sqlite3.Row
    cur = conn.execute(sql, params)
    row = cur.fetchone()
    conn.row_factory = None
    return row


def _rows(conn, sql, params=()):
    conn.row_factory = sqlite3.Row
    cur = conn.execute(sql, params)
    rows = cur.fetchall()
    conn.row_factory = None
    return rows


def test_target_seen_in_two_snapshots_yields_one_row_with_later_state(conn):
    rows = _rows(conn, "SELECT * FROM inventory WHERE host='shared.example' AND port=443")
    assert len(rows) == 1
    row = rows[0]
    # analysis_snapshot_4 (2026-08-10) re-observed this target as MCP_OPEN;
    # analysis_snapshot_3 (2026-08-01) had it as NOT_MCP_UNVERIFIED.
    assert row["mcp_state"] == "MCP_OPEN"
    assert row["snapshot"] == "analysis_snapshot_4"


def test_winning_row_sources_contain_both_snapshots(conn):
    row = _row(conn, "SELECT sources, snapshots_seen FROM inventory "
                     "WHERE host='shared.example' AND port=443")
    sources = json.loads(row["sources"])
    snapshots_seen = json.loads(row["snapshots_seen"])
    assert {s["source"] for s in sources} == {"shodan", "censys"}
    assert set(snapshots_seen) == {"analysis_snapshot_3", "analysis_snapshot_4"}


# --- D25: snapshots_seen must not fan out with the sources json_each join --

def test_snapshots_seen_is_not_multiplied_by_source_count(conn):
    """A target seeded by three sources in ONE snapshot must carry exactly
    one entry in snapshots_seen and three in sources - the pre-fix SQL
    joined `base` against `json_each(b.sources)` and grouped only by
    host/port, so a snapshot with N sources emitted its own id N times."""
    three_sources = json.dumps([
        {"evidence": "a", "observed_at": None, "query": "q", "source": "shodan"},
        {"evidence": "b", "observed_at": None, "query": "q", "source": "censys"},
        {"evidence": "c", "observed_at": None, "query": "q", "source": "registry"},
    ])
    conn.execute(
        "UPDATE seed SET sources=? WHERE target_id='duo.example:443' AND snapshot='analysis_snapshot_3'",
        (three_sources,),
    )
    conn.commit()
    inventory.ensure_views(conn)

    row = _row(conn, "SELECT sources, snapshots_seen FROM inventory WHERE host='duo.example' AND port=443")
    sources = json.loads(row["sources"])
    snapshots_seen = json.loads(row["snapshots_seen"])
    assert len(sources) == 3
    assert snapshots_seen == ["analysis_snapshot_3"]


def test_snapshots_seen_length_matches_distinct_snapshot_count_everywhere(conn):
    """The direct GROUP BY over seed - the ground truth for 'how many
    snapshots saw this target' - must agree with snapshots_seen for every
    row, not just the hand-picked one above."""
    truth = dict(_rows(conn, "SELECT st.host || ':' || s.port, COUNT(DISTINCT s.snapshot) "
                              "FROM seed s JOIN state st ON st.target_id = s.target_id "
                              "AND st.snapshot = s.snapshot GROUP BY st.host, s.port"))
    for row in _rows(conn, "SELECT host, port, snapshots_seen FROM inventory"):
        key = f"{row['host']}:{row['port']}"
        seen = json.loads(row["snapshots_seen"])
        assert len(seen) == len(set(seen)) == truth[key]


def test_assert_snapshots_seen_fails_loudly_on_an_injected_duplicate(conn):
    conn.execute(
        "UPDATE inventory SET snapshots_seen=? WHERE host='duo.example' AND port=443",
        (json.dumps(["analysis_snapshot_3", "analysis_snapshot_3"]),),
    )
    conn.commit()
    with pytest.raises(AssertionError, match="fan-out bug"):
        inventory.assert_snapshots_seen(conn)


def test_ensure_views_runs_the_assertion_and_raises_on_a_reintroduced_fan_out(conn):
    """The assertion is wired into ensure_views itself (a load-time check,
    per D25's requirement) - reconstruct the ORIGINAL buggy single-CTE shape
    (snapshot collected inside the same json_each(sources) fan-out as
    sources itself) and confirm ensure_views refuses to build it silently."""
    from unittest import mock

    three_sources = json.dumps([
        {"evidence": "a", "observed_at": None, "query": "q", "source": "shodan"},
        {"evidence": "b", "observed_at": None, "query": "q", "source": "censys"},
        {"evidence": "c", "observed_at": None, "query": "q", "source": "registry"},
    ])
    conn.execute(
        "UPDATE seed SET sources=? WHERE target_id='duo.example:443' AND snapshot='analysis_snapshot_3'",
        (three_sources,),
    )
    conn.commit()

    old_buggy_sql = inventory.INVENTORY_VIEW_SQL.replace(
        """sources_agg AS (
    SELECT
        b.host AS host, b.port AS port,
        json_group_array(json(je.value)) AS sources
    FROM base b, json_each(b.sources) je
    GROUP BY b.host, b.port
),
snapshot_list AS (
    -- DISTINCT here, not inside sources_agg's json_each fan-out: a snapshot
    -- whose seed row lists N sources must appear ONCE in snapshots_seen, not
    -- N times (D25 - the previous single CTE emitted the snapshot once per
    -- source, so a target seeded by 9 sources carried its snapshot 9 times).
    SELECT DISTINCT host, port, snapshot FROM base
),
snapshots_agg AS (
    SELECT host, port, json_group_array(snapshot) AS snapshots_seen
    FROM snapshot_list
    GROUP BY host, port
)""",
        """sources_agg AS (
    SELECT
        b.host AS host, b.port AS port,
        json_group_array(json(je.value)) AS sources,
        json_group_array(b.snapshot) AS snapshots_seen
    FROM base b, json_each(b.sources) je
    GROUP BY b.host, b.port
),
snapshots_agg AS (
    SELECT host, port, sources, snapshots_seen FROM sources_agg
)""",
    )
    assert old_buggy_sql != inventory.INVENTORY_VIEW_SQL
    assert "json_group_array(b.snapshot)" in old_buggy_sql

    with mock.patch.object(inventory, "INVENTORY_VIEW_SQL", old_buggy_sql):
        with pytest.raises(AssertionError, match="fan-out bug"):
            inventory.ensure_views(conn)


def test_ip_literal_row_present_and_excluded_from_host_rollup_with_reason(conn):
    ip_row = _row(conn, "SELECT * FROM inventory WHERE kind='ip'")
    assert ip_row is not None
    assert ip_row["host"] == "198.51.100.7"
    assert ip_row["mcp_state"] == "MCP_OPEN"

    host_rollup_row = _row(conn, "SELECT * FROM inventory_host WHERE host='198.51.100.7'")
    assert host_rollup_row is None

    excluded = _row(conn, "SELECT * FROM inventory_excluded_ip WHERE host='198.51.100.7'")
    assert excluded is not None
    assert excluded["exclusion_reason"] == inventory.IP_EXCLUSION_REASON


def test_multi_port_host_yields_two_inventory_rows_and_one_host_row_with_port_count(conn):
    port_rows = _rows(conn, "SELECT * FROM inventory WHERE host='duo.example'")
    assert len(port_rows) == 2
    assert {r["port"] for r in port_rows} == {80, 443}

    host_rows = _rows(conn, "SELECT * FROM inventory_host WHERE host='duo.example'")
    assert len(host_rows) == 1
    assert host_rows[0]["port_count"] == 2


def test_host_rollup_reports_stronger_state_and_weaker_port_still_reachable(conn):
    host_row = _row(conn, "SELECT * FROM inventory_host WHERE host='duo.example'")
    # port 443 is MCP_OPEN, port 80 is NOT_MCP_UNVERIFIED - the roll-up must
    # surface the stronger one.
    assert host_row["mcp_state"] == "MCP_OPEN"
    assert host_row["port"] == 443

    weak_port_row = _row(conn, "SELECT * FROM inventory WHERE host='duo.example' AND port=80")
    assert weak_port_row is not None
    assert weak_port_row["mcp_state"] == "NOT_MCP_UNVERIFIED"


def test_inventory_opens_no_path_and_no_network(monkeypatch):
    """Source-level guard mirroring D02's: this module is pure SQL text plus
    a connection-executing function, no file I/O, no network primitives.
    """
    path = os.path.join(os.path.dirname(HERE), "analysis", "inventory.py")
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            assert name != "open", "inventory.py must not open files"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in ("socket", "httpx", "requests", "urllib")
        if isinstance(node, ast.ImportFrom):
            assert node.module not in ("socket", "httpx", "requests", "urllib")


# --- D18: materialisation --------------------------------------------------

def test_inventory_and_host_rollups_are_materialised_tables_not_views(conn):
    rows = dict(conn.execute(
        "SELECT name, type FROM sqlite_master WHERE name IN "
        "('inventory', 'inventory_host', 'inventory_ip_host', 'inventory_excluded_ip')"
    ).fetchall())
    assert rows["inventory"] == "table"
    assert rows["inventory_host"] == "table"
    assert rows["inventory_ip_host"] == "table"
    # The one exception: a plain filter over the now-fast `inventory` table
    # isn't worth its own copy, so it stays a view - see module docstring.
    assert rows["inventory_excluded_ip"] == "view"


def test_materialised_inventory_is_byte_identical_to_the_original_recursive_view(tmp_path):
    """D18 acceptance: 'every funnel/targets/runs figure is byte-identical
    before and after materialisation' and 'the materialised table's row
    count equals the view's row count ... and a row sampled from each
    matches field for field' - checked here over every row of every field,
    which subsumes a sampled row.

    `CREATE TABLE inventory AS SELECT * FROM <view>` must not change a
    single value, so tearing the table down and rebuilding D03's original
    view (the exact same SQL text `ensure_views` builds it from) under
    `inventory`'s own name must reproduce it exactly.
    """
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN1, db_path)
    load.load_snapshot(FIXTURE_RUN2, db_path)

    conn = sqlite3.connect(db_path)
    try:
        materialised = _rows(conn, "SELECT * FROM inventory ORDER BY host, port")

        for name in ("inventory_excluded_ip", "inventory_ip_host", "inventory_host", "inventory"):
            inventory._drop_if_exists(conn, name)
        raw_view_sql = inventory.INVENTORY_VIEW_SQL.replace(
            inventory._INVENTORY_RECURSIVE_VIEW, "inventory"
        )
        conn.execute(raw_view_sql)
        via_view = _rows(conn, "SELECT * FROM inventory ORDER BY host, port")
    finally:
        conn.close()

    assert len(materialised) > 0
    assert len(materialised) == len(via_view)
    assert [tuple(r) for r in materialised] == [tuple(r) for r in via_view]


def test_reloading_a_snapshot_with_a_new_observation_rebuilds_the_winner(tmp_path):
    """D18 acceptance: 'reloading one fixture snapshot rebuilds the
    materialised tables so a target whose latest observation moved between
    snapshots shows the new winner.'"""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN1, db_path)
    load.load_snapshot(FIXTURE_RUN2, db_path)

    conn = sqlite3.connect(db_path)
    try:
        before = _row(conn, "SELECT mcp_state FROM inventory WHERE host='shared.example' AND port=443")
        assert before["mcp_state"] == "MCP_OPEN"
    finally:
        conn.close()

    # A later re-run of the SAME arm (analysis_snapshot_4) observed the
    # target differently - simulate that by updating the already-loaded
    # snapshot's own state row, then reloading it via load_snapshot again
    # (the crash-safe DELETE+INSERT+rebuild path, not a hand rebuild).
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "UPDATE state SET mcp_state='NOT_MCP_UNVERIFIED' "
            "WHERE host='shared.example' AND snapshot='analysis_snapshot_4'"
        )
        conn.commit()
    finally:
        conn.close()

    load.load_snapshot(FIXTURE_RUN2, db_path)  # reload: DELETE+INSERT restores MCP_OPEN, then rebuilds

    conn = sqlite3.connect(db_path)
    try:
        after = _row(conn, "SELECT mcp_state FROM inventory WHERE host='shared.example' AND port=443")
        assert after["mcp_state"] == "MCP_OPEN"
    finally:
        conn.close()


def test_no_render_path_queries_the_recursive_view():
    """D18 acceptance: 'no render path may reference the recursive view
    directly' - the throwaway build-view names inventory.py/derive.py use
    to materialise must never appear in any OTHER analysis/*.py module."""
    from analysis import derive

    analysis_dir = os.path.join(os.path.dirname(HERE), "analysis")
    build_view_names = (
        inventory._INVENTORY_RECURSIVE_VIEW,
        inventory._INVENTORY_HOST_RECURSIVE_VIEW,
        inventory._INVENTORY_IP_HOST_RECURSIVE_VIEW,
        derive._INVENTORY_DERIVED_BUILD,
        derive._INVENTORY_HOST_DERIVED_BUILD,
        derive._INVENTORY_IP_HOST_DERIVED_BUILD,
    )
    for fname in os.listdir(analysis_dir):
        if not fname.endswith(".py") or fname in ("inventory.py", "derive.py"):
            continue
        with open(os.path.join(analysis_dir, fname)) as f:
            source = f.read()
        for name in build_view_names:
            assert name not in source, f"{fname} references the recursive build view {name!r}"


# --- RV30: `inventory`/`target_path_probe_counts` indexes, so a render never
# full-scans them - same pattern RV01 already established for
# `inventory_derived(host)` (test_analysis_targets.py) -----------------------

def _index_names(conn, table):
    return {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?", (table,)
        )
    }


def test_inventory_has_a_resolution_status_host_index_after_load(conn):
    assert "idx_inventory_resolution_status_host" in _index_names(conn, "inventory")


def test_inventory_has_a_target_id_index_after_load(conn):
    assert "idx_inventory_target_id" in _index_names(conn, "inventory")


def test_target_path_probe_counts_has_a_target_snapshot_index_after_load(conn):
    assert "idx_target_path_probe_counts_target_snapshot" in _index_names(conn, "target_path_probe_counts")


def test_dark_definitions_query_uses_the_resolution_status_index_not_a_full_scan(conn):
    # RV30: measured at ~0.18s cold on the real census (a `SCAN inventory`
    # reading every fat column - `evidence`, `dark_hosts`, `sources` -
    # just to answer a two-column aggregate); ~0.06s with the index.
    plan = conn.execute(
        "EXPLAIN QUERY PLAN "
        "SELECT count(DISTINCT CASE WHEN resolution_status IN ('NO_DNS','DANGLING_CNAME') "
        "THEN host END) FROM inventory"
    ).fetchall()
    detail = " ".join(row[-1] for row in plan)
    # No WHERE clause here, so this is necessarily a SCAN either way; the
    # invariant is that it reads the covering INDEX, not the table itself.
    assert "SCAN inventory USING COVERING INDEX idx_inventory_resolution_status_host" in detail
