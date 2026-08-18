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
