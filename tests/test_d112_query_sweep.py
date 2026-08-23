"""D112: D104 fixed the diff cards' `?` bind placeholder but left a second,
un-caught way for a rendered "show the query" block to be unrunnable - a
prose token in angle brackets (`<this rung's own hostnames>`,
analysis/funnel.py's takeoverable-rung composition shape). This module is
the global sweep D104 never wrote: every "show the query" / "show the ...
query" block on / /funnel /runs /targets and every loaded snapshot's
/drill?snapshot= page, split on `;` so a block that renders more than one
statement can't hide an offender behind an earlier one, checked for BOTH a
bind placeholder and an angle-bracketed prose token, then actually executed
through `sql.run_sql` with no extra bindings.

`<=` / `<>` / bare `<` or `>` are real SQL operators and must not be flagged
- the prose-token regex requires a letter immediately after the opening
`<`, which no operator ever has.

Fully offline: fixtures committed under tests/fixtures/, one HTTP server
against a real (if temporary) sqlite file, no live network, no `claude`
subprocess, no sleep on real time.
"""
import html
import http.client
import os
import re
import threading

import pytest

from analysis import derivations, funnel, load, server, sql

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot")  # carries verdicts
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_2")

# Matches every "show the query" family summary this codebase renders:
# "show the query", "show the headline's own query", "show the total's own
# query", "show the path-distribution query" - anything ending "query"
# right before the closing </summary>, followed by the <pre> block itself.
_QUERY_BLOCK_RE = re.compile(
    r"<summary>show[^<]*?query</summary><pre>(.*?)</pre>", re.S
)
_STYLE_RE = re.compile(r"<style>.*?</style>", re.S)
# A prose token: '<' immediately followed by a letter (no SQL operator -
# <=, <>, <, > - ever has a letter right after '<') ... up to the matching
# '>'.
_PROSE_TOKEN_RE = re.compile(r"<[A-Za-z][^<>]*>")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def running_server(db_path):
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent-for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def _all_routes(db_path):
    snapshots = [
        row[0] for row in sql.run_sql(
            "SELECT DISTINCT snapshot FROM inventory_derived ORDER BY snapshot", db_path=db_path
        ).rows
    ]
    assert snapshots, "fixture set must load at least one snapshot"
    return ["/", "/funnel", "/runs", "/targets"] + [f"/drill?snapshot={s}" for s in snapshots]


def _statements_in(body):
    """Every individual SQL statement rendered in `body`'s "show the
    query" blocks, with the <style> block stripped first (D112's own
    requirement - CSS can carry a stray '<' or ';' that has nothing to do
    with a rendered query)."""
    stripped = _STYLE_RE.sub("", body)
    statements = []
    for block in _QUERY_BLOCK_RE.findall(stripped):
        text = html.unescape(block)
        for stmt in text.split(";"):
            stmt = stmt.strip()
            if stmt:
                statements.append(stmt)
    return statements


def test_every_rendered_query_statement_has_no_placeholder_and_runs_clean(running_server, db_path):
    routes = _all_routes(db_path)
    all_statements = []
    for route in routes:
        status, body = _get(running_server, route)
        assert status == 200, f"{route} did not render"
        for stmt in _statements_in(body):
            all_statements.append((route, stmt))

    # Sanity: the sweep actually found something on every route, and it
    # reaches the takeoverable rung's per-run composition (this story's own
    # defect surface) on both / and /funnel - proving the sweep is not
    # vacuous rather than hardcoding "59" or "2".
    routes_with_statements = {route for route, _ in all_statements}
    assert routes_with_statements == set(routes)
    host_scoped = [
        (route, stmt) for route, stmt in all_statements
        if "verdict_takeoverable IS NOT NULL" in stmt
    ]
    assert {route for route, _ in host_scoped} >= {"/", "/funnel"}

    for route, stmt in all_statements:
        assert "?" not in stmt, f"{route}: bind placeholder in rendered statement: {stmt!r}"
        assert not _PROSE_TOKEN_RE.search(stmt), (
            f"{route}: angle-bracketed prose token in rendered statement: {stmt!r}"
        )
        sql.run_sql(stmt, db_path=db_path)  # must not raise, no extra bindings supplied


def test_sql_operators_that_use_angle_brackets_are_not_flagged_as_prose():
    for benign in ("a <= b", "a <> b", "a < b", "a > b", "a >= b", "count(*) < 5 AND x > 1"):
        assert not _PROSE_TOKEN_RE.search(benign), benign
    assert _PROSE_TOKEN_RE.search("WHERE host IN (<this rung's own hostnames>)")


def test_takeoverable_composition_shape_is_a_runnable_subquery_reproducing_the_strip(db_path):
    import sqlite3
    conn = sqlite3.connect(db_path)
    try:
        expected = funnel._host_scoped_composition(conn, derivations.judged_takeoverable_hosts(conn))
    finally:
        conn.close()
    expected_rows = {(r["snapshot"], r["arm"], r["targets"]) for r in expected}

    shape = funnel.HOST_SCOPED_COMPOSITION_SQL_SHAPE
    assert "?" not in shape
    assert not _PROSE_TOKEN_RE.search(shape)

    result = sql.run_sql(shape, db_path=db_path)
    assert {tuple(row) for row in result.rows} == expected_rows
    assert expected_rows, "fixture must actually exercise the takeoverable composition"
