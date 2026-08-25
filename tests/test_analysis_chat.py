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
    """Returns (run_fn, calls). `calls` collects each (argv, kwargs) pair so
    a test can inspect what was actually sent - including the prompt, which
    travels as `kwargs["input"]`, never argv (see chat.py) - not just that a
    call happened; `replies[i]` is the raw stdout for the i-th call, the
    last reply repeats if more calls happen than replies given."""
    calls = []

    def fn(argv, **kwargs):
        calls.append((argv, kwargs))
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
    # The raw prose is evidence, never promoted into the narration slot -
    # that would render the identical string twice, once as evidence and
    # once as if it were an authoritative answer.
    assert turn["narration"] != unparseable
    assert turn["not_checked"] is not None

    html = chat.render_transcript_html(turn)
    assert "not able to help with that request" in html
    assert html.index("Unparseable reply") < html.index('class="narr"')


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


def test_answer_grounded_in_a_file_read_alone_is_not_marked_not_checked(db_path):
    # RV15 AC1: a turn answered from a file read with no SQL is a fully
    # checked answer - not_checked stays whatever the model (correctly)
    # says, never forced non-None just because there was no query.
    sql_reply = _envelope(json.dumps({"read": "analysis/classify.py"}))
    narr_reply = _envelope(json.dumps({
        "narration": "domain_class is decided by classify.py's zone table.",
        "not_checked": None,
    }))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("how is domain_class decided", db_path=db_path, run_fn=run_fn)

    assert turn["not_checked"] is None
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["read"]
    assert turn["steps"][0]["path"] == "analysis/classify.py"
    assert len(calls) == 2


def test_declining_both_tools_states_the_reason_without_a_parse_error_label(db_path):
    # RV15 AC2 + req3: a reply that parses cleanly but deliberately names
    # neither tool is shown plainly - never mislabelled as unparseable, and
    # never forced to fabricate a query just to have named one.
    sql_reply = _envelope(json.dumps({
        "note": "this asks for my opinion, not something in the data or the code",
    }))
    run_fn, calls = _fake_run([sql_reply])

    turn = chat.ask("what do you think of this project", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 1  # no narration call - nothing was consulted
    assert turn["narration"] == "this asks for my opinion, not something in the data or the code"
    assert turn["not_checked"] == chat._NOT_CHECKED_NO_QUERY
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["note"]
    assert "raw" not in kinds

    html = chat.render_transcript_html(turn)
    assert "Neither tool used" in html
    assert "Unparseable reply" not in html


def test_declining_both_tools_with_no_note_still_names_that_nothing_was_consulted(db_path):
    sql_reply = _envelope(json.dumps({}))
    run_fn, calls = _fake_run([sql_reply])

    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 1
    assert turn["narration"] == chat._NO_TOOL_NARRATION
    assert turn["not_checked"] == chat._NOT_CHECKED_NO_QUERY


def test_a_genuinely_unparseable_reply_is_still_reported_as_unparseable_not_a_decline(db_path):
    # The neither-tool decline path (above) must not swallow the real parse
    # failure path - they use different narration wording (RV15 req3 is about
    # a deliberate, legible decision, not text that never parsed at all).
    run_fn, calls = _fake_run([_envelope("I'm not able to help with that request.")])

    turn = chat.ask("anything", db_path=db_path, run_fn=run_fn)

    assert turn["narration"] == chat._UNPARSEABLE_NARRATION
    assert turn["narration"] != chat._NO_TOOL_NARRATION
    kinds = [s["kind"] for s in turn["steps"]]
    assert kinds == ["raw"]


def test_tool_choice_prompt_presents_sql_and_file_read_as_peers(db_path):
    # RV15 req1: neither tool is presented as the default move.
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    chat.ask("q", db_path=db_path, run_fn=run_fn)

    first_prompt = calls[0][1]["input"]
    assert "PEER" in first_prompt
    assert "SQL-writing half" not in first_prompt
    assert "Include at least one of the two" not in first_prompt
    assert "as checked an answer as a query is" in first_prompt


def test_the_narrator_boundary_line_still_travels_on_every_narration_call(db_path):
    # RV15 req4: the narrator boundary is unchanged and must not be
    # weakened while req1's prompt rewrite happens.
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    chat.ask("q", db_path=db_path, run_fn=run_fn)

    narration_prompt = calls[1][1]["input"]
    assert "issue a verdict on dark-state, resolution, RDAP or takeover" in narration_prompt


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


def test_prompt_travels_on_stdin_not_argv(db_path):
    """D27: a 1000-row result serialised into an argv element measures past
    Linux's ARG_MAX - the prompt must go in via `input=`, never argv."""
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    calls = []

    def fn(argv, **kwargs):
        calls.append((argv, kwargs))
        idx = min(len(calls) - 1, 1)
        return _FakeCompleted([sql_reply, narr_reply][idx])

    chat.ask("q", db_path=db_path, run_fn=fn)

    assert len(calls) == 2
    for argv, kwargs in calls:
        assert argv == ["claude", "-p", "-", "--model", "sonnet", "--output-format", "json"]
        assert "input" in kwargs and isinstance(kwargs["input"], str) and len(kwargs["input"]) > 0


def test_large_result_does_not_raise_and_evidence_is_reported_capped(db_path):
    """D27 acceptance: 'A 1000-row result does not raise, and the transcript
    says the evidence was capped.' A recursive CTE stands in for a big
    result without needing a big fixture."""
    big_query = (
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x<1000) "
        "SELECT x FROM cnt"
    )
    sql_reply = _envelope(json.dumps({"sql": big_query}))
    narr_reply = _envelope(json.dumps({"narration": "1000 rows.", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("give me a lot of rows", db_path=db_path, run_fn=run_fn)

    assert len(calls) == 2  # both calls completed - no OSError from an oversized argv
    rows_step = next(s for s in turn["steps"] if s["kind"] == "rows")
    assert rows_step["evidence_capped"] is True
    assert len(rows_step["result"].rows) == 1000  # shown to the reader, uncapped up to ROW_LIMIT

    html = chat.render_transcript_html(turn)
    assert "sent to the model as evidence" in html


def test_evidence_row_limit_is_independent_of_the_display_row_limit(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("show all targets", db_path=db_path, run_fn=run_fn, evidence_row_limit=2)

    rows_step = next(s for s in turn["steps"] if s["kind"] == "rows")
    assert rows_step["evidence_capped"] is True
    assert len(rows_step["result"].rows) == 12  # the reader still sees every row
    # `assert narr_call_kwargs` (a non-empty dict) was true regardless of
    # what evidence_row_limit did - argv is the same constant list every
    # call, the prompt travels on stdin. The real claim is IN that stdin
    # text: the narration call was handed only the capped 2 rows, not all 12.
    _narr_argv, narr_call_kwargs = calls[1]
    assert "only the first 2 rows were sent to you as evidence" in narr_call_kwargs["input"]


def test_truncated_display_rows_are_reported_to_the_reader(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, _calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("show targets", db_path=db_path, run_fn=run_fn, row_limit=2)

    rows_step = next(s for s in turn["steps"] if s["kind"] == "rows")
    assert rows_step["result"].truncated is True
    html = chat.render_transcript_html(turn)
    assert "the query matched more" in html


def test_missing_claude_binary_renders_a_named_failure_without_raising(db_path):
    def fn(argv, **kwargs):
        raise FileNotFoundError("no such file: claude")

    turn = chat.ask("anything", db_path=db_path, run_fn=fn)

    assert turn["steps"][-1]["kind"] == "error"
    assert "claude" in turn["steps"][-1]["message"].lower()
    assert "could not" in turn["narration"].lower() or "not found" in turn["narration"].lower() or "claude" in turn["narration"].lower()


def test_claude_timeout_renders_a_named_failure_without_raising(db_path):
    # D55: the claude subprocess call had no timeout at all - a hung call
    # pinned the thread indefinitely. Reached via chat.subprocess (already
    # imported by chat.py itself) rather than importing subprocess in this
    # file - test_no_test_spawns_the_claude_binary below forbids that, and
    # this raises the exception type without ever spawning anything.
    def fn(argv, **kwargs):
        raise chat.subprocess.TimeoutExpired(cmd=argv, timeout=chat.CLAUDE_TIMEOUT_SECONDS)

    turn = chat.ask("anything", db_path=db_path, run_fn=fn)

    assert turn["steps"][-1]["kind"] == "error"
    assert "timeout" in turn["steps"][-1]["message"].lower() or str(chat.CLAUDE_TIMEOUT_SECONDS) in turn["steps"][-1]["message"]


def test_non_zero_returncode_renders_a_named_failure_without_raising(db_path):
    class _Failed:
        stdout = ""
        stderr = "rate limited"
        returncode = 1

    def fn(argv, **kwargs):
        return _Failed()

    turn = chat.ask("anything", db_path=db_path, run_fn=fn)

    assert turn["steps"][-1]["kind"] == "error"
    assert "rate limited" in turn["steps"][-1]["message"]


def test_none_stdout_renders_a_named_failure_without_raising(db_path):
    def fn(argv, **kwargs):
        return _FakeCompleted(None)

    turn = chat.ask("anything", db_path=db_path, run_fn=fn)

    assert turn["steps"][-1]["kind"] == "error"


def test_a_sql_fence_followed_by_a_json_fence_parses_the_second(db_path):
    """D27 acceptance: 'the most likely Sonnet shape, a ```sql fence
    followed by a ```json fence, parses to nothing' today - only the first
    fence is ever considered."""
    reply = (
        "```sql\nSELECT 1\n```\n"
        "```json\n" + json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}) + "\n```"
    )
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, _calls = _fake_run([_envelope(reply), narr_reply])

    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)

    assert turn["steps"][0]["kind"] == "sql"
    assert turn["steps"][0]["sql"] == "SELECT target_id FROM state LIMIT 1"


def test_a_stray_brace_in_a_trailing_postamble_does_not_defeat_the_parse(db_path):
    reply = (
        json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"})
        + "\n\nLet me know if you have any {questions}!"
    )
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, _calls = _fake_run([_envelope(reply), narr_reply])

    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)

    assert turn["steps"][0]["kind"] == "sql"
    assert turn["steps"][0]["sql"] == "SELECT target_id FROM state LIMIT 1"


def test_unparseable_narration_reply_shows_raw_text_not_promoted_to_narration(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    unparseable_narr = "Sorry, I can't summarise that."
    run_fn, _calls = _fake_run([sql_reply, _envelope(unparseable_narr)])

    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)

    assert turn["narration"] != unparseable_narr
    assert turn["not_checked"] is not None
    raw_steps = [s for s in turn["steps"] if s["kind"] == "raw"]
    assert raw_steps and raw_steps[0]["text"] == unparseable_narr

    html = chat.render_transcript_html(turn)
    assert "summarise that" in html


def test_not_checked_is_never_silently_none_when_the_rows_settle_nothing(db_path):
    # Path 1: nothing parseable at all.
    run_fn, _ = _fake_run([_envelope("garbage")])
    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)
    assert turn["not_checked"] is not None

    # Path 2: the query failed.
    write_reply = _envelope(json.dumps({"sql": "INSERT INTO state (target_id) VALUES ('x:1')"}))
    run_fn2, _ = _fake_run([write_reply])
    turn2 = chat.ask("q", db_path=db_path, run_fn=run_fn2)
    assert turn2["not_checked"] is not None


def test_a_deadline_timeout_is_reported_like_any_other_sql_error(db_path, monkeypatch):
    # D55: sql.run_sql now aborts a runaway query with sql.QueryTimeout - a
    # plain Exception subclass, not sqlite3.Error - so chat.ask must catch
    # it explicitly or a slow/pathological query would crash the whole chat
    # turn instead of being reported like any other failed query.
    from analysis import sql as sql_mod

    def _raise_timeout(*args, **kwargs):
        raise sql_mod.QueryTimeout("query aborted after exceeding its 5.0s deadline")

    monkeypatch.setattr(sql_mod, "run_sql", _raise_timeout)
    sql_reply = _envelope(json.dumps({"sql": "WITH RECURSIVE cnt(x) AS (SELECT 1) SELECT x FROM cnt"}))
    run_fn, _ = _fake_run([sql_reply])
    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)
    assert turn["not_checked"] is not None
    assert "could not run" in turn["narration"]


def test_cost_note_is_rendered_in_the_transcript(db_path):
    sql_reply = _envelope(json.dumps({"sql": "SELECT target_id FROM state LIMIT 1"}))
    narr_reply = _envelope(json.dumps({"narration": "ok", "not_checked": None}))
    run_fn, _calls = _fake_run([sql_reply, narr_reply])

    turn = chat.ask("q", db_path=db_path, run_fn=run_fn)
    html = chat.render_transcript_html(turn)

    assert turn["cost_note"] in html


def test_no_test_spawns_the_claude_binary():
    # This file never imports subprocess at all - every run_fn passed to
    # chat.ask() is a plain Python callable the test controls, so there is
    # no path by which a test here could spawn a real process. Checked via
    # AST (not a substring search) so this guard can't be fooled by its own
    # assertion text mentioning "subprocess".
    import ast

    tree = ast.parse(pathlib.Path(__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            # `import subprocess` alone was checked before; `from subprocess
            # import run` walks past an ast.Import-only scan untouched.
            imported.add(node.module.split(".")[0])
    assert "subprocess" not in imported
