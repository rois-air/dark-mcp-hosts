import ast
import os
import sqlite3

import pytest

from analysis import derive, inventory, load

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
