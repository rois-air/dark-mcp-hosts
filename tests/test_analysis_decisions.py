import json
import os
import sqlite3

import pytest

from analysis import decisions, review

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


def test_module_writes_only_under_analysis_db(tmp_path, monkeypatch):
    # F19: the old version of this guard only grepped decisions.py's own
    # source text for two literal path strings - it never observed an
    # actual write, so it could not see that write_decision() writes
    # wherever a caller's db_path points it. Prove the real property
    # instead, by listing the filesystem: a write with an explicit db_path
    # in one directory, run from a DIFFERENT working directory, must leave
    # every new file confined to the directory derived from that db_path -
    # nothing appears in the cwd, and nothing appears anywhere else.
    cwd_dir = tmp_path / "cwd"
    target_dir = tmp_path / "elsewhere" / "data"
    cwd_dir.mkdir()
    target_dir.mkdir(parents=True)
    monkeypatch.chdir(cwd_dir)

    db_path = str(target_dir / "census.sqlite")
    decisions.write_decision(
        "t11", None, "unknown", "", "alice", "2026-08-22T10:00:00Z", "run-a",
        db_path=db_path,
    )

    assert sorted(os.listdir(target_dir)) == ["census.sqlite", "decisions.jsonl"]
    assert os.listdir(cwd_dir) == []


def _repo_analysis_db_listing():
    path = os.path.join(HERE, "..", "analysis-db")
    return set(os.listdir(path)) if os.path.isdir(path) else None


# R18 -----------------------------------------------------------------------


def test_export_defaults_beside_the_database_never_the_repo_analysis_dir(tmp_path):
    # F13: the export path used to be a literal resolved against whatever
    # the process's working directory happened to be, so a caller (like the
    # server) that supplies only db_path silently exported into THIS
    # repository's own analysis-db/decisions.jsonl instead of beside its
    # own database.
    before = _repo_analysis_db_listing()

    db_path = _db(tmp_path)
    new_id = decisions.write_decision(
        "t9", None, "unknown", "", "alice", "2026-08-24T10:00:00Z", "run-a",
        db_path=db_path,
    )

    default_jsonl = tmp_path / "decisions.jsonl"
    assert default_jsonl.exists()
    rows = _read_jsonl(str(default_jsonl))
    assert [r["id"] for r in rows] == [new_id]

    after = _repo_analysis_db_listing()
    assert after == before, (
        "write_decision() with no jsonl_path wrote into the repository's own "
        "analysis-db directory instead of beside its own database"
    )


def test_read_decision_ignores_an_unrelated_schema_and_never_mutates_it(tmp_path):
    db_path = _db(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    conn.execute("INSERT INTO unrelated VALUES (1)")
    conn.commit()
    conn.close()

    assert decisions.read_decision("t10", "host10.example", db_path=db_path) is None
    assert decisions.read_history("t10", "host10.example", db_path=db_path) == []

    conn = sqlite3.connect(db_path)
    tables = {
        r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    conn.close()
    assert tables == {"unrelated"}, (
        "read_decision/read_history created review_decision on a read"
    )


def test_read_decision_on_a_readonly_db_file_returns_none_not_raise(tmp_path):
    db_path = _db(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()

    os.chmod(db_path, 0o444)
    try:
        assert decisions.read_decision("t11", None, db_path=db_path) is None
        assert decisions.read_history("t11", None, db_path=db_path) == []
    finally:
        os.chmod(db_path, 0o644)


def test_review_route_renders_rather_than_raising_against_a_readonly_db(tmp_path):
    """R18/AC3, route-rendering half: a GET of /review must not blow up just
    because the decisions db it's pointed at is unwritable - `read_decision`
    being safe in isolation (the unit test above) doesn't prove the render
    path that calls it end-to-end never raises."""
    db_path = _db(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()
    os.chmod(db_path, 0o444)

    runs_root = str(tmp_path / "runs")
    run_dir = os.path.join(runs_root, "2026-08-22-run")
    os.makedirs(run_dir, exist_ok=True)
    target_id, host = "netlify1.example:443", "netlify1.example"
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump([{
            "target_id": target_id, "host": host, "resolution_status": "RESOLVES",
            "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
            "checked_at": "2026-08-22T00:00:00Z",
            "verdict": {
                "takeoverable": False, "method": "PROVIDER_FINGERPRINT",
                "platform": "Netlify", "confidence": "low", "review": True,
            },
        }], f)

    try:
        body = review.render_body(
            runs_root, selected=(target_id, host), decisions_db_path=db_path,
        )
    finally:
        os.chmod(db_path, 0o644)

    assert f"<code>{target_id}</code>" in body


def test_failed_export_append_leaves_no_committed_row(tmp_path):
    db_path = _db(tmp_path)
    export_dir = tmp_path / "unwritable"
    export_dir.mkdir()
    jsonl_path = str(export_dir / "sub" / "decisions.jsonl")  # "sub" can't be made

    os.chmod(str(export_dir), 0o500)  # no write permission, so os.makedirs fails
    try:
        with pytest.raises(OSError):
            decisions.write_decision(
                "t12", None, "unknown", "", "alice", "2026-08-24T10:00:00Z",
                "run-a", db_path=db_path, jsonl_path=jsonl_path,
            )
    finally:
        os.chmod(str(export_dir), 0o700)

    # The transaction (including ensure_schema's CREATE TABLE) rolled back
    # whole, so an absent table reads the same as zero rows: either way,
    # nothing about this failed write survived.
    conn = sqlite3.connect(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM review_decision").fetchone()[0]
    except sqlite3.OperationalError:
        count = 0
    finally:
        conn.close()
    assert count == 0
    assert not os.path.exists(jsonl_path)


def test_commit_failure_after_a_successful_append_undoes_the_append(tmp_path, monkeypatch):
    # sqlite3.Connection is a C type - it can't be monkeypatched directly,
    # so wrap the real connection and fail only its commit() once, leaving
    # rollback()/execute()/close() untouched.
    db_path = _db(tmp_path)
    jsonl_path = _jsonl(tmp_path)

    class _FailOnCommit:
        def __init__(self, real):
            self._real = real

        def commit(self):
            raise sqlite3.OperationalError("simulated commit failure")

        def __getattr__(self, name):
            return getattr(self._real, name)

    real_connect = sqlite3.connect

    def fake_connect(path, *a, **kw):
        return _FailOnCommit(real_connect(path, *a, **kw))

    monkeypatch.setattr(decisions.sqlite3, "connect", fake_connect)
    with pytest.raises(sqlite3.OperationalError):
        decisions.write_decision(
            "t13", None, "unknown", "", "alice", "2026-08-24T10:00:00Z",
            "run-a", db_path=db_path, jsonl_path=jsonl_path,
        )

    # The append happened, then the commit it was waiting on failed - the
    # rollback must undo the append too, or the export would carry a line
    # for a row that was never actually committed.
    assert _read_jsonl(jsonl_path) == []
