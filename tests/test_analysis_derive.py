import ast
import json
import os
import sqlite3

import pytest

from analysis import derivations, derive, inventory, load

HERE = os.path.dirname(__file__)
FIXTURE = os.path.join(HERE, "fixtures", "analysis_snapshot_derive")


@pytest.fixture
def conn(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE, db_path)
    c = sqlite3.connect(db_path)
    inventory.ensure_views(c)
    derive.ensure_view(c)
    yield c
    c.close()


def _row(conn, host):
    conn.row_factory = sqlite3.Row
    cur = conn.execute("SELECT * FROM inventory_derived WHERE host=?", (host,))
    row = cur.fetchone()
    conn.row_factory = None
    return row


def test_mcp_auth_protected_is_confirmed_confidence_and_auth_gated_access(conn):
    row = _row(conn, "authproc.example")
    assert row["mcp_state"] == "MCP_AUTH_PROTECTED"
    assert row["mcp_confidence"] == "CONFIRMED"
    assert row["access"] == "AUTH_GATED"


def test_mcp_open_unconfirmed_is_probable_confidence_and_open_access(conn):
    row = _row(conn, "unconfirmed.example")
    assert row["mcp_state"] == "MCP_OPEN_UNCONFIRMED"
    assert row["mcp_confidence"] == "PROBABLE"
    assert row["access"] == "OPEN"


def test_live_but_not_mcp_row_gets_last_seen_from_probe_not_seed(conn):
    row = _row(conn, "notmcp.example")
    assert row["mcp_confidence"] == "NONE"
    assert row["access"] is None
    # The capture's observed_at (09:10), never the seed source's (07-15).
    assert row["last_seen_live"] == "2026-08-11T09:10:00+00:00"
    assert row["last_seen_source"] == "PROBE"
    assert row["last_seen_live_reason"] is None


def test_censys_web_unreached_row_is_null_with_no_timestamp_reason(conn):
    row = _row(conn, "stale.example")
    assert row["mcp_confidence"] == "INDICATED"
    assert row["access"] == "UNREACHED"
    assert row["last_seen_live"] is None
    assert row["last_seen_source"] is None
    assert row["last_seen_live_reason"] == "SOURCE_HAS_NO_TIMESTAMP"


def test_registry_row_is_null_with_listing_reason(conn):
    row = _row(conn, "listed.example")
    assert row["mcp_confidence"] == "NONE"
    assert row["access"] is None
    assert row["last_seen_live"] is None
    assert row["last_seen_source"] is None
    assert row["last_seen_live_reason"] == "SOURCE_IS_A_LISTING"


def test_last_seen_live_reason_never_falls_back_to_the_snapshot_date(conn):
    # 2026-08-11 is MANIFEST["taken_at"] for this fixture - it must never
    # appear as a last_seen_live value for a row with no real timestamp.
    for host in ("stale.example", "listed.example"):
        row = _row(conn, host)
        assert row["last_seen_live"] != "2026-08-11"


def test_raw_mcp_state_remains_queryable_alongside_the_derived_columns(conn):
    row = _row(conn, "authproc.example")
    assert set(row.keys()) >= {"mcp_state", "mcp_confidence", "access",
                                "last_seen_live", "last_seen_source",
                                "last_seen_live_reason"}


def test_partitions_hold_over_the_fixture_set(conn):
    counts = derive.assert_partitions(conn)
    total = conn.execute("SELECT COUNT(*) FROM inventory_derived").fetchone()[0]
    assert sum(counts["mcp_confidence"].values()) == total
    mcp_positive_total = total - counts["mcp_confidence"].get("NONE", 0)
    assert sum(counts["access"].values()) == mcp_positive_total


def test_injected_unmapped_mcp_state_makes_the_partition_assertion_fail_loudly(conn):
    conn.execute("UPDATE state SET mcp_state='MCP_TOTALLY_NEW_STATE' WHERE host='listed.example'")
    # D18: inventory_derived is a materialised TABLE, rebuilt only on demand -
    # not a view that would see this UPDATE immediately. A real state change
    # only reaches it through a reload (inventory.ensure_views then
    # derive.ensure_view), same as load.load_snapshot does.
    inventory.ensure_views(conn)
    derive.ensure_view(conn)
    with pytest.raises(derive.UnmappedStateError, match="MCP_TOTALLY_NEW_STATE"):
        derive.assert_partitions(conn)


def test_known_non_mcp_states_never_trip_the_unmapped_guard(conn):
    # NOT_MCP_UNVERIFIED (used by notmcp.example and listed.example) is a
    # legitimate, expected NONE - not "unmapped".
    derive.assert_partitions(conn)  # must not raise


def test_derive_opens_no_path_and_no_network():
    """Source-level guard mirroring D02/D03's: this module is pure SQL text
    plus connection-executing functions, no file I/O, no network primitives."""
    path = os.path.join(os.path.dirname(HERE), "analysis", "derive.py")
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            assert name != "open", "derive.py must not open files"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in ("socket", "httpx", "requests", "urllib")
        if isinstance(node, ast.ImportFrom):
            assert node.module not in ("socket", "httpx", "requests", "urllib")


# --- pure-function unit tests (no DB needed) --------------------------------

def test_mcp_confidence_pure_function_matches_the_two_axis_spec():
    assert derive.mcp_confidence("MCP_OPEN") == "CONFIRMED"
    assert derive.mcp_confidence("MCP_AUTH_PROTECTED") == "CONFIRMED"
    assert derive.mcp_confidence("MCP_PRESENT_DISABLED") == "CONFIRMED"
    assert derive.mcp_confidence("MCP_OPEN_UNCONFIRMED") == "PROBABLE"
    assert derive.mcp_confidence("MCP_ENDPOINT_PROBE_FAILED") == "PROBABLE"
    assert derive.mcp_confidence("MCP_PRESENT_UNREACHED") == "INDICATED"
    assert derive.mcp_confidence("NOT_MCP_UNVERIFIED") == "NONE"
    assert derive.mcp_confidence("something-nobody-wired-up") == "NONE"


def test_access_pure_function_is_null_for_non_mcp_and_never_nests_confidence():
    assert derive.access("MCP_OPEN") == "OPEN"
    assert derive.access("MCP_OPEN_UNCONFIRMED") == "OPEN"
    assert derive.access("MCP_AUTH_PROTECTED") == "AUTH_GATED"
    assert derive.access("MCP_PRESENT_DISABLED") == "DISABLED"
    assert derive.access("MCP_ENDPOINT_PROBE_FAILED") == "UNREACHED"
    assert derive.access("MCP_PRESENT_UNREACHED") == "UNREACHED"
    assert derive.access("NOT_MCP_UNVERIFIED") is None


def test_last_seen_pure_function_prefers_probe_over_seed_when_live():
    live, source, reason = derive.last_seen(
        "HTTP_OK", [{"source": "shodan", "observed_at": "2026-07-01T00:00:00Z"}],
        "2026-08-01T00:00:00Z",
    )
    assert (live, source, reason) == ("2026-08-01T00:00:00Z", "PROBE", None)


def test_last_seen_pure_function_falls_back_to_seed_when_not_live():
    live, source, reason = derive.last_seen(
        "NO_DNS", [{"source": "shodan", "observed_at": "2026-07-01T00:00:00Z"}], None,
    )
    assert (live, source, reason) == ("2026-07-01T00:00:00Z", "SEED", None)


def test_last_seen_pure_function_reason_codes_by_family():
    assert derive.last_seen("TLS_ONLY", [{"source": "censys_web", "observed_at": None}], None) \
        == (None, None, "SOURCE_HAS_NO_TIMESTAMP")
    assert derive.last_seen("NO_DNS", [{"source": "registry:official", "observed_at": None}], None) \
        == (None, None, "SOURCE_IS_A_LISTING")


# --- D30: last_seen_live is normalised to one representation -----------------
#
# Raw observed_at shapes disagree across sources: captures carry microseconds
# plus a `+00:00` offset, seed sources are either `Z`-suffixed or (registry)
# bare naive strings with no offset at all. A self-contained minimal base
# table (not a fixture snapshot) drives derive._derived_view_sql directly,
# the same SQL every real *_derived table is built from, so this exercises
# production code rather than re-deriving the logic in the test.

def _mini_derived_conn(rows):
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE mini (target_id TEXT, sources TEXT, liveness TEXT, "
        "probe_at TEXT, mcp_state TEXT)"
    )
    conn.executemany(
        "INSERT INTO mini VALUES (?, ?, ?, ?, ?)",
        [(r["target_id"], r["sources"], r["liveness"], r["probe_at"], r["mcp_state"])
         for r in rows],
    )
    conn.execute(derive._derived_view_sql("mini_derived", "mini"))
    return conn


def _seed_sources_json(observed_at):
    return json.dumps([{"source": "registry:official", "observed_at": observed_at}])


def test_naive_z_suffixed_and_offset_seed_timestamps_normalise_identically():
    conn = _mini_derived_conn([
        {"target_id": "naive.example", "liveness": "NO_DNS", "probe_at": None,
         "mcp_state": "NOT_MCP_UNVERIFIED", "sources": _seed_sources_json("2026-08-10T00:00:00")},
        {"target_id": "zsuffix.example", "liveness": "NO_DNS", "probe_at": None,
         "mcp_state": "NOT_MCP_UNVERIFIED", "sources": _seed_sources_json("2026-08-10T00:00:00Z")},
        {"target_id": "offset.example", "liveness": "NO_DNS", "probe_at": None,
         "mcp_state": "NOT_MCP_UNVERIFIED", "sources": _seed_sources_json("2026-08-10T00:00:00+00:00")},
    ])
    try:
        rows = dict(conn.execute("SELECT target_id, last_seen_live FROM mini_derived").fetchall())
    finally:
        conn.close()
    assert rows == {
        "naive.example": "2026-08-10T00:00:00+00:00",
        "zsuffix.example": "2026-08-10T00:00:00+00:00",
        "offset.example": "2026-08-10T00:00:00+00:00",
    }


def test_probe_timestamp_microseconds_are_normalised_away():
    conn = _mini_derived_conn([
        {"target_id": "probed.example", "liveness": "HTTP_OK",
         "probe_at": "2026-08-12T18:14:12.851935+00:00",
         "mcp_state": "MCP_OPEN", "sources": "[]"},
    ])
    try:
        value = conn.execute(
            "SELECT last_seen_live FROM mini_derived WHERE target_id='probed.example'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert value == "2026-08-12T18:14:12+00:00"


def test_naive_and_offset_aware_same_instant_compare_equal_in_a_range_query():
    # Before D30's normalisation, a naive value (a strict string prefix of
    # its offset-aware twin at the same instant) sorted as strictly EARLIER
    # than an aware cutoff at the identical moment - so a `>=` filter could
    # wrongly exclude a row that is, in fact, exactly at the boundary.
    conn = _mini_derived_conn([
        {"target_id": "naive.example", "liveness": "NO_DNS", "probe_at": None,
         "mcp_state": "NOT_MCP_UNVERIFIED", "sources": _seed_sources_json("2026-08-10T00:00:00")},
        {"target_id": "aware.example", "liveness": "NO_DNS", "probe_at": None,
         "mcp_state": "NOT_MCP_UNVERIFIED", "sources": _seed_sources_json("2026-08-10T00:00:00+00:00")},
    ])
    try:
        cutoff = "2026-08-10T00:00:00+00:00"
        hosts = {r[0] for r in conn.execute(
            "SELECT target_id FROM mini_derived WHERE last_seen_live >= ?", (cutoff,)
        ).fetchall()}
    finally:
        conn.close()
    assert hosts == {"naive.example", "aware.example"}


# --- RV30: `inventory_derived` indexes, so the funnel's watchlist/group-by
# queries stop full-scanning it on every render - same pattern RV01 already
# established for `inventory_derived(host)` ----------------------------------

def _index_names(conn, table):
    return {
        row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?", (table,)
        )
    }


def test_inventory_derived_has_a_paas_zone_index_after_load(conn):
    assert "idx_inventory_derived_paas_zone" in _index_names(conn, "inventory_derived")


def test_inventory_derived_has_a_funnel_columns_covering_index_after_load(conn):
    assert "idx_inventory_derived_funnel_cols" in _index_names(conn, "inventory_derived")


def test_paas_zone_by_watchlist_query_uses_the_paas_zone_index_not_a_full_scan(conn):
    # RV30: measured at ~1.6s cold on the real census before this index (a
    # `SCAN i LEFT-JOIN` - the ~24-zone watchlist forcing one full table scan
    # per zone); ~0.02s after.
    card = derivations.paas_zone_by_watchlist(conn)
    plan = conn.execute("EXPLAIN QUERY PLAN " + card.sql).fetchall()
    detail = " ".join(row[-1] for row in plan)
    assert "SEARCH inventory_derived USING INDEX idx_inventory_derived_paas_zone" in detail
    assert "SCAN inventory_derived" not in detail


def test_confidence_group_by_query_uses_the_funnel_columns_covering_index(conn):
    # RV30: measured at ~0.11-0.16s cold on the real census before this
    # index (a bare `SCAN inventory_derived` reading every fat column -
    # `evidence`, `sources`, `dark_hosts`, `checked_at` - to answer a
    # two-column GROUP BY); ~0.05-0.09s after.
    plan = conn.execute(
        "EXPLAIN QUERY PLAN "
        "SELECT mcp_confidence, mcp_state, count(*) FROM inventory_derived "
        "GROUP BY mcp_confidence, mcp_state"
    ).fetchall()
    detail = " ".join(row[-1] for row in plan)
    assert "SCAN inventory_derived USING COVERING INDEX idx_inventory_derived_funnel_cols" in detail


def test_residue_path_distribution_query_uses_permanent_indexes_not_an_automatic_one(conn):
    # RV30: with no index on `inventory(target_id)`/
    # `target_path_probe_counts(target_id, snapshot)`, SQLite built an
    # AUTOMATIC COVERING INDEX over the FULL 65,659-row `inventory` table on
    # every render (cost scales with the table, not the ~135-row lookup) -
    # measured at ~0.3s on the real census; permanent indexes remove the
    # per-render rebuild.
    card = derivations.residue_path_count_distribution(conn)
    plan = conn.execute("EXPLAIN QUERY PLAN " + card.sql).fetchall()
    detail = " ".join(row[-1] for row in plan)
    assert "AUTOMATIC COVERING INDEX" not in detail
    assert "idx_inventory_target_id" in detail
    assert "idx_target_path_probe_counts_target_snapshot" in detail
