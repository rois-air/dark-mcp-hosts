"""D15: the chat writes SQL, this module runs it read-only.

No test here spawns the real `claude` binary - every `run_fn` is a plain
Python callable the test controls, never `subprocess.run` pointed at an
actual executable. `test_no_test_spawns_the_claude_binary` proves that by
scanning this file's own source, so the guard can't silently rot if a
later edit reaches for the real thing.
"""
import json
import os
import pathlib
import sqlite3

import pytest

from analysis import chat, load

HERE = os.path.dirname(__file__)
FIXTURE_RUN = os.path.join(HERE, "fixtures", "analysis_snapshot")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN, path)
    return path


class _FakeCompleted:
    def __init__(self, stdout):
        self.stdout = stdout


def _envelope(result_text):
    return json.dumps({"result": result_text})


def _fake_run(replies):
    """Returns (run_fn, calls). `calls` collects each argv so a test can
    assert on it; `replies[i]` is the raw stdout for the i-th call, the
    last reply repeats if more calls happen than replies given."""
    calls = []

    def fn(argv, **kwargs):
        calls.append(argv)
        idx = min(len(calls) - 1, len(replies) - 1)
        return _FakeCompleted(replies[idx])

    return fn, calls


def test_executes_sql_and_shows_it_and_rows_before_narration(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state ORDER BY target_id LIMIT 2"}))
    narr_reply = _envelope(json.dumps({"narration": "Two targets, as asked.", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("show me two targets", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 2
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["sql", "rows"]
    assert turn["steps"][0]["sql"] == "SELECT target_id FROM state ORDER BY target_id LIMIT 2"
    assert len(turn["steps"][1]["result"].rows) == 2
    assert turn["narration"] == "Two targets, as asked."

    html = chat.render_transcript_html(turn)
    sql_pos = html.index("Ran SQL")
    rows_pos = html.index("Rows")
    narr_pos = html.index('class="narr"')
    assert sql_pos < rows_pos < narr_pos


def test_reply_wrapped_in_json_fence_parses(db_path):
    fenced = "```json\n" + json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}) + "\n```"
    narr_reply = _envelope(json.dumps({"narration": "One row.", "not_checked": None}))
    run_fn, _calls = _fake_run([_envelope(fenced), narr_reply])

    turn = chat.ask("one target please", db_path=db_path, run_fn=run_fn)

    assert turn["steps"][0]["kind"] == "sql"
    assert turn["steps"][0]["sql"] == "SELECT target_id FROM state LIMIT 1"


def test_reply_with_prose_preamble_parses(db_path):
    prose = 'Sure, here is the query:\n' + json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}) + '\nHope that helps!'
    narr_reply = _envelope(json.dumps({"narration": "One row.", "not_checked": None}))
    run_fn, _calls = _fake_run([_envelope(prose), narr_reply])

    turn = chat.ask("one target please", db_path=db_path, run_fn=run_fn)

    assert turn["steps"][0]["kind"] == "sql"
    assert turn["steps"][0]["sql"] == "SELECT target_id FROM state LIMIT 1"


def test_unparseable_reply_surfaces_raw_text_and_does_not_raise(db_path):
    unparseable = "I'm not able to help with that request."
    run_fn, calls = _fake_run([_envelope(unparseable)])

    turn = chat.ask("anything", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 1  # no narration call - there was no SQL to run
    assert turn["steps"] == [{"kind": "raw", "text": unparseable}]
    assert turn["narration"] == unparseable

    html = chat.render_transcript_html(turn)
    assert "not able to help with that request" in html


def test_write_statement_fails_at_read_only_boundary_and_modifies_nothing(db_path):
    before = _row_count(db_path, "state")
    write_reply = _envelope(json.dumps({"sql": "INSERT INTO state (target_id) VALUES ('evil:1')"}))
    run_fn, calls = _fake_run([write_reply])

    turn = chat.ask("add a row", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 1  # no narration call - the query never produced rows
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["sql", "error"]
    assert "readonly" in turn["steps"][1]["message"].lower() or "read-only" in turn["steps"][1]["message"].lower()
    assert _row_count(db_path, "state") == before


def _row_count(db_path, table):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def test_rendered_transcript_places_sql_and_rows_before_narration_text(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({"narration": "Here is one target.", "not_checked": None}))
    run_fn, _calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("one target", db_path=db_path, run_fn=run_fn)
    html = chat.render_transcript_html(turn)

    assert html.index("Ran SQL") < html.index("Rows")
    assert html.index("Rows") < html.index("Here is one target.")


def test_narration_that_leaves_something_unchecked_renders_the_line(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({
        "narration": "This one target opened MCP.",
        "not_checked": "whether any other target in the same run behaves the same way",
    }))
    run_fn, _calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("did it open MCP", db_path=db_path, run_fn=run_fn)

    assert turn["not_checked"] == "whether any other target in the same run behaves the same way"
    html = chat.render_transcript_html(turn)
    assert "What I did not check:" in html
    assert "whether any other target in the same run behaves the same way" in html
    assert html.index("This one target opened MCP.") < html.index("What I did not check:")


def test_read_file_step_runs_alongside_sql_and_is_displayed(db_path):
    sql_reply = _envelope(json.dumps({
        "sql": "SELECT target_id FROM state LIMIT 1",
        "read": "analysis/classify.py",
    }))
    narr_reply = _envelope(json.dumps({"narration": "Explained via the code.", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("how does domain_class get decided", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 2
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["sql", "rows", "read"]
    read_step = turn["steps"][2]
    assert read_step["path"] == "analysis/classify.py"
    assert "def " in read_step["content"]

    html = chat.render_transcript_html(turn)
    assert "Read <code>analysis/classify.py</code>" in html
    assert html.index("Rows") < html.index("Read <code>analysis/classify.py</code>")
    assert html.index("Read <code>analysis/classify.py</code>") < html.index('class="narr"')


def test_read_only_reply_with_no_sql_still_produces_a_turn(db_path):
    sql_reply = _envelope(json.dumps({"read": "analysis/classify.py"}))
    narr_reply = _envelope(json.dumps({"narration": "Here's what the code does.", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("what does classify.py do", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 2
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["read"]
    assert turn["narration"] == "Here's what the code does."


def test_read_outside_repo_root_is_refused_and_displayed(db_path):
    sql_reply = _envelope(json.dumps({"read": "../outside_secret.txt"}))
    narr_reply = _envelope(json.dumps({"narration": "Could not read that file.", "not_checked": None}))
    run_fn, _calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("read a file outside the repo", db_path=db_path, run_fn=run_fn)

    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["read_error"]
    html = chat.render_transcript_html(turn)
    assert "Read refused" in html


def test_no_network_at_import(monkeypatch):
    import importlib
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    import analysis.chat
    importlib.reload(analysis.chat)


def test_cost_note_reflects_number_of_model_calls(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, _calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)
    assert "0.16" in turn["cost_note"]

    unparseable_run_fn, _calls2 = _fake_run([_envelope("nope")])
    turn2 = chat.ask("q2", db_path=db_path, run_fn=unparseable_run_fn)
    assert "0.08" in turn2["cost_note"]


def test_no_test_spawns_the_claude_binary():
    # This file never imports subprocess at all - every run_fn passed to
    # chat.ask() is a plain Python callable the test controls, so there is
    # no path by which a test here could spawn a real process. Checked via
    # AST (not a substring search) so this guard can't be fooled by its own
    # assertion text mentioning "subprocess".
    import ast

    tree = ast.parse(pathlib.Path(__file__).read_text())
    imported = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "subprocess" not in imported
