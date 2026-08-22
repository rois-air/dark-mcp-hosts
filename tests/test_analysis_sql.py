import ast
import os
import sqlite3

import pytest

from analysis import load, sql

HERE = os.path.dirname(__file__)
FIXTURE_RUN = os.path.join(HERE, "fixtures", "analysis_snapshot")
REPO_ROOT = os.path.dirname(HERE)


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN, path)
    return path


def _row_count(path, table):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def test_select_returns_rows(db_path):
    result = sql.run_sql("SELECT target_id FROM state ORDER BY target_id", db_path=db_path)
    assert result.columns == ["target_id"]
    assert len(result.rows) == 12
    assert result.truncated is False


def _write_statements(evil_path):
    return [
        "INSERT INTO state (target_id) VALUES ('x')",
        "UPDATE state SET mcp_state='X'",
        "DELETE FROM state",
        "DROP TABLE state",
        f"ATTACH DATABASE '{evil_path}' AS evil",
    ]


def test_write_statements_fail_and_change_nothing(db_path, tmp_path):
    evil_path = str(tmp_path / "evil.sqlite")
    before = _row_count(db_path, "state")
    for statement in _write_statements(evil_path):
        with pytest.raises(sqlite3.Error):
            sql.run_sql(statement, db_path=db_path)
    assert _row_count(db_path, "state") == before
    # ATTACH must not even create the side file it names.
    assert not os.path.exists(evil_path)


def test_row_cap_truncates_and_signals(db_path):
    result = sql.run_sql("SELECT target_id FROM state ORDER BY target_id", db_path=db_path, row_limit=5)
    assert len(result.rows) == 5
    assert result.truncated is True


def test_row_cap_not_signalled_when_under_limit(db_path):
    result = sql.run_sql("SELECT target_id FROM state", db_path=db_path, row_limit=1000)
    assert result.truncated is False


def _exceeded_deadline_clock():
    """A `time_fn` that reports the deadline already passed on its SECOND
    call - the first call sets the deadline (`time_fn() + deadline_seconds`
    in run_sql), the second is the progress handler's very first check. No
    real sleep anywhere (CLAUDE.md: never sleep on real time in a test)."""
    calls = [0.0, 10_000.0]

    def _fn():
        return calls.pop(0) if calls else 10_000.0

    return _fn


def test_a_runaway_recursive_query_is_aborted_by_the_deadline_not_hung(db_path):
    # D55: a WITH RECURSIVE query with no terminating condition previously
    # hung the calling thread forever - a SIGALRM cannot interrupt a
    # sqlite3_step call. The progress handler can, and does here: the fake
    # clock reports the deadline already exceeded on the handler's first
    # check, so this returns almost immediately rather than spinning.
    with pytest.raises(sql.QueryTimeout):
        sql.run_sql(
            "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt) "
            "SELECT x FROM cnt",
            db_path=db_path,
            time_fn=_exceeded_deadline_clock(),
        )


def test_a_query_that_finishes_before_the_deadline_is_unaffected(db_path):
    # A real clock (or a fake one that never reaches the deadline) must
    # never abort an ordinary, fast query.
    result = sql.run_sql(
        "SELECT target_id FROM state ORDER BY target_id",
        db_path=db_path,
        deadline_seconds=60.0,
    )
    assert len(result.rows) > 0


def test_formatter_distinguishes_null_from_empty_string():
    result = sql.QueryResult(columns=["a", "b"], rows=[(None, ""), ("x", "y")], truncated=False)
    text = sql.format_table(result)
    lines = text.splitlines()
    assert "NULL" in lines[2]
    data_line = lines[2].split(" | ")
    assert data_line[0].strip() == "NULL"
    assert data_line[1].strip() == ""


def test_formatter_reports_truncation():
    result = sql.QueryResult(columns=["a"], rows=[(1,), (2,)], truncated=True)
    text = sql.format_table(result)
    assert "truncated to 2 rows" in text


def test_cli_sql_prints_table(db_path, capsys, monkeypatch):
    from analysis import __main__ as analysis_main
    monkeypatch.setattr(load, "DB_PATH", db_path)
    analysis_main.main(["sql", "SELECT count(*) AS n FROM state"])
    out = capsys.readouterr().out
    assert "n" in out
    assert "12" in out


def test_cli_sql_write_statement_exits_non_zero(db_path, monkeypatch):
    from analysis import __main__ as analysis_main
    monkeypatch.setattr(load, "DB_PATH", db_path)
    with pytest.raises(SystemExit) as exc_info:
        analysis_main.main(["sql", "DELETE FROM state"])
    assert exc_info.value.code != 0


def test_sql_opens_no_network_primitive():
    """Source-level guard mirroring D02/D03/D04's: this module only ever
    opens the local sqlite file, read-only. No network primitive at all."""
    path = os.path.join(os.path.dirname(HERE), "analysis", "sql.py")
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in ("socket", "httpx", "requests", "urllib", "subprocess")
        if isinstance(node, ast.ImportFrom):
            assert node.module not in ("socket", "httpx", "requests", "urllib", "subprocess")
