import ast
import json
import os
import sqlite3

import pytest

from analysis import decisions

HERE = os.path.dirname(__file__)


def _db(tmp_path):
    return str(tmp_path / "census.sqlite")


def _jsonl(tmp_path):
    return str(tmp_path / "decisions.jsonl")


def _read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def test_null_host_dedupes_to_one_live_row_plus_one_superseded(tmp_path):
    db_path = _db(tmp_path)
    jsonl_path = _jsonl(tmp_path)

    first_id = decisions.write_decision(
        "t1", None, "unknown", "", "alice", "2026-08-22T10:00:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )
    second_id = decisions.write_decision(
        "t1", None, "confirmed", "looked real", "alice", "2026-08-22T10:05:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )

    conn = sqlite3.connect(db_path)
    rows = conn.execute(
        "SELECT id, superseded_by FROM review_decision WHERE target_id='t1' ORDER BY id"
    ).fetchall()
    conn.close()

    assert len(rows) == 2
    assert rows[0] == (first_id, second_id)
    assert rows[1] == (second_id, None)

    live = sqlite3.connect(db_path).execute(
        "SELECT id FROM review_decision WHERE target_id='t1' AND superseded_by IS NULL"
    ).fetchall()
    assert live == [(second_id,)]


def test_reopened_store_reads_back_reason_reviewer_timestamp_across_run_ids(tmp_path):
    db_path = _db(tmp_path)
    jsonl_path = _jsonl(tmp_path)

    decisions.write_decision(
        "t2", "example.com", "rejected", "no MCP marker on any path",
        "bob", "2026-08-22T09:00:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )

    # Fresh connection against the same file, a DIFFERENT run id in play -
    # the decision must still be found without any pipeline re-run.
    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT target_id, host, verdict, reason, reviewer, ts, run_id "
        "FROM review_decision WHERE target_id='t2' AND host='example.com'"
    ).fetchone()
    conn.close()

    assert row == (
        "t2", "example.com", "rejected", "no MCP marker on any path",
        "bob", "2026-08-22T09:00:00Z", "run-a",
    )

    decisions.write_decision(
        "t3", "other.example", "unknown", "", "carol", "2026-08-22T11:00:00Z", "run-b",
        db_path=db_path, jsonl_path=jsonl_path,
    )
    conn = sqlite3.connect(db_path)
    row2 = conn.execute(
        "SELECT run_id FROM review_decision WHERE target_id='t2' AND host='example.com'"
    ).fetchone()
    conn.close()
    assert row2 == ("run-a",)


def test_jsonl_export_agrees_with_the_table_row_for_row_including_a_supersede(tmp_path):
    db_path = _db(tmp_path)
    jsonl_path = _jsonl(tmp_path)

    decisions.write_decision(
        "t4", None, "unknown", "", "alice", "2026-08-22T10:00:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )
    decisions.write_decision(
        "t5", "host5.example", "confirmed", "verified live", "alice",
        "2026-08-22T10:01:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )
    decisions.write_decision(
        "t4", None, "rejected", "false positive", "bob",
        "2026-08-22T10:02:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    table_rows = {
        r["id"]: dict(r)
        for r in conn.execute("SELECT * FROM review_decision").fetchall()
    }
    conn.close()

    jsonl_rows = {r["id"]: r for r in _read_jsonl(jsonl_path)}

    assert set(table_rows) == set(jsonl_rows)
    for row_id, table_row in table_rows.items():
        exported = jsonl_rows[row_id]
        for field in ("target_id", "host", "verdict", "reason", "reviewer", "ts", "run_id"):
            assert exported[field] == table_row[field], (row_id, field)


def test_reject_with_blank_reason_raises_and_leaves_store_unchanged(tmp_path):
    db_path = _db(tmp_path)
    jsonl_path = _jsonl(tmp_path)

    decisions.write_decision(
        "t6", None, "unknown", "", "alice", "2026-08-22T10:00:00Z", "run-a",
        db_path=db_path, jsonl_path=jsonl_path,
    )

    def _count():
        conn = sqlite3.connect(db_path)
        n = conn.execute("SELECT COUNT(*) FROM review_decision").fetchone()[0]
        conn.close()
        return n

    before = _count()
    for blank in ("", "   ", None):
        with pytest.raises(decisions.DecisionError):
            decisions.write_decision(
                "t7", None, "rejected", blank, "alice",
                "2026-08-22T10:03:00Z", "run-a",
                db_path=db_path, jsonl_path=jsonl_path,
            )
        assert _count() == before

    assert len(_read_jsonl(jsonl_path)) == 1


def test_unknown_verdict_raises_and_leaves_store_unchanged(tmp_path):
    db_path = _db(tmp_path)
    jsonl_path = _jsonl(tmp_path)

    with pytest.raises(decisions.DecisionError):
        decisions.write_decision(
            "t8", None, "maybe", "reason", "alice",
            "2026-08-22T10:00:00Z", "run-a",
            db_path=db_path, jsonl_path=jsonl_path,
        )

    assert not os.path.exists(db_path)
    assert not os.path.exists(jsonl_path)


def test_module_writes_only_under_analysis_db():
    path = os.path.join(HERE, "..", "analysis", "decisions.py")
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source, filename=path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for forbidden in ("runs/", "runs\\", "snapshots/", "snapshots\\"):
                assert forbidden not in node.value, (
                    f"decisions.py contains a path literal touching {forbidden!r}: {node.value!r}"
                )
    # The only paths this module writes to are derived from DB_DIR /
    # load.DB_DIR ("analysis-db"), never a literal outside it.
    assert decisions.DB_DIR == "analysis-db"
    assert decisions.DB_PATH.startswith("analysis-db")
    assert decisions.JSONL_PATH.startswith("analysis-db")
