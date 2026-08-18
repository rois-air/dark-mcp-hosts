"""D15/D16: the chat panel in mockup.html's #drill - the model WRITES SQL
and may ask to READ one repo file, this module is the only thing that ever
RUNS either.

Two `claude` subprocess calls per turn, never more:

 1. given the question, the live schema and the option to name one file to
    read, the model replies with the SQL to run and/or the file to read -
    it never sees a row of data or file content at this point, only table/
    view definitions;
 2. given that SQL, the rows D05's read-only path actually returned, and
    any file content D16's fs_read.read_file returned, the model replies
    with narration grounded in that evidence, plus an optional
    `not_checked` line naming what it does not settle.

The transcript this produces is rendered as ordered steps - Ran SQL, then
Rows, then narration - never narration first with evidence beneath it,
which is the whole point: every sentence stays pinned to a query and rows
the reader can see, copy and re-run.

`_parse_reply` never raises. Stage 5 uses this exact envelope
(`claude -p ... --output-format json`, whose `result` is a JSON *string*)
and fails to parse it on 100% of records in one arm while the envelope
itself is fine - so a code-fenced reply, a reply with a prose preamble, and
a reply that never contains JSON at all are all first-class outcomes here,
never an exception.

stdlib only: html, json, re, sqlite3, subprocess. The `claude` subprocess
this module shells out to is this layer's one permitted exception to "no
network path" (CLAUDE.md / DASHBOARD.md); it opens no socket of its own.
"""
import html
import json
import re
import sqlite3
import subprocess

from . import fs_read
from . import load
from . import sql as sql_mod

COST_PER_CALL = 0.08  # measured: ~37k cached system-prompt tokens/invocation

_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL)
_JSON_OBJ_RE = re.compile(r"\{.*\}", re.DOTALL)


def _e(value):
    return html.escape(str(value)) if value is not None else ""


def _run_claude(prompt, run_fn):
    run_fn = run_fn or subprocess.run
    argv = ["claude", "-p", prompt, "--model", "sonnet", "--output-format", "json"]
    proc = run_fn(argv, capture_output=True, text=True)
    return proc.stdout


def _extract_json_text(text):
    """Strip a ```json fence if present, else fall back to the first
    `{...}` span so a prose preamble doesn't block parsing."""
    fence = _FENCE_RE.search(text)
    if fence:
        return fence.group(1).strip()
    obj = _JSON_OBJ_RE.search(text)
    return obj.group(0) if obj else text


def _parse_reply(stdout):
    """Unwrap the `claude -p ... --output-format json` envelope and parse
    its `result` as a JSON object, tolerating a code fence or a prose
    preamble. Returns (data, raw_text): `data` is None - never a raised
    exception - if nothing parseable was found, and `raw_text` is always
    available so the caller can surface it instead.
    """
    try:
        envelope = json.loads(stdout)
        result = envelope["result"] if isinstance(envelope, dict) and "result" in envelope else envelope
        raw = result if isinstance(result, str) else json.dumps(result)
    except (json.JSONDecodeError, TypeError):
        raw = stdout

    try:
        data = json.loads(_extract_json_text(raw))
    except (json.JSONDecodeError, ValueError):
        return None, raw
    return (data, raw) if isinstance(data, dict) else (None, raw)


def _schema_text(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type IN ('table', 'view') "
            "AND sql IS NOT NULL ORDER BY name"
        ).fetchall()
    finally:
        conn.close()
    return "\n".join(r[0] for r in rows)


def _sql_prompt(question, schema_text):
    return (
        "You are the SQL-writing half of a read-only chat over a recon "
        "database. You do not see any row of data yourself - you write one "
        "query, the server runs it read-only, and a follow-up turn will "
        "show you exactly the rows it returned.\n\n"
        "You may also name ONE file in this repo to have read, when the "
        "question is about how the code or docs work rather than about the "
        "data itself - the server reads it, you never get a shell.\n\n"
        f"Schema:\n{schema_text}\n\nQuestion: {question}\n\n"
        "Reply with ONLY a JSON object with keys: "
        '"sql" (string, a single read-only SELECT statement, omit if not '
        'needed) and "read" (string, a repo-relative file path, omit if '
        "not needed). Include at least one of the two."
    )


def _narration_prompt(question, query, result, read_path=None, read_content=None):
    evidence = []
    if query:
        evidence.append(f"SQL: {query}\nRows:\n{sql_mod.format_table(result)}")
    if read_path:
        evidence.append(f"Read {read_path}:\n{read_content}")
    return (
        "You are narrating the result of a chat turn, for a reader who can "
        "already see the same evidence above your reply. You may not "
        "assert any fact absent from the evidence below, and you may not "
        "issue a verdict on dark-state, resolution, RDAP or takeover - "
        "those are already decided upstream and are not yours to judge.\n\n"
        f"Question: {question}\n\n" + "\n\n".join(evidence) + "\n\n"
        "Reply with ONLY a JSON object with keys: "
        '"narration" (string, your answer grounded only in the evidence '
        'above) and "not_checked" (string or null - name anything the '
        "evidence above does not settle; null only if nothing is left "
        "unchecked)."
    )


def _cost_note(n_calls):
    total = COST_PER_CALL * n_calls
    plural = "" if n_calls == 1 else "s"
    return f"~${total:.2f} ({n_calls} model call{plural}, ~37k cached tokens each)"


def ask(question, db_path=None, run_fn=None, row_limit=None):
    """Run one chat turn. Returns a dict:
    `question`, `steps` (ordered list of {"kind": ...} dicts - "sql",
    "rows", "error" or "raw"), `narration`, `not_checked` (or None) and
    `cost_note`. Never raises on a bad or unparseable LLM reply, and never
    executes a query outside D05's read-only path.
    """
    db_path = db_path or load.DB_PATH
    n_calls = 0

    sql_stdout = _run_claude(_sql_prompt(question, _schema_text(db_path)), run_fn)
    n_calls += 1
    sql_data, sql_raw = _parse_reply(sql_stdout)
    query = sql_data.get("sql") if sql_data else None
    read_path = sql_data.get("read") if sql_data else None
    has_query = isinstance(query, str) and bool(query.strip())
    has_read = isinstance(read_path, str) and bool(read_path.strip())

    if not has_query and not has_read:
        return {
            "question": question,
            "steps": [{"kind": "raw", "text": sql_raw}],
            "narration": sql_raw,
            "not_checked": None,
            "cost_note": _cost_note(n_calls),
        }

    steps = []
    result = None
    if has_query:
        steps.append({"kind": "sql", "sql": query})
        try:
            result = sql_mod.run_sql(query, db_path=db_path, row_limit=row_limit or sql_mod.ROW_LIMIT)
        except sqlite3.Error as exc:
            steps.append({"kind": "error", "message": str(exc)})
            return {
                "question": question,
                "steps": steps,
                "narration": f"The query could not run: {exc}",
                "not_checked": None,
                "cost_note": _cost_note(n_calls),
            }
        steps.append({"kind": "rows", "result": result})

    read_content = None
    if has_read:
        try:
            read_content, truncated = fs_read.read_file(read_path)
            steps.append({"kind": "read", "path": read_path, "content": read_content, "truncated": truncated})
        except fs_read.AccessDenied as exc:
            steps.append({"kind": "read_error", "path": read_path, "message": str(exc)})
            read_content = None

    narr_stdout = _run_claude(
        _narration_prompt(question, query if has_query else None, result, read_path if has_read else None, read_content),
        run_fn,
    )
    n_calls += 1
    narr_data, narr_raw = _parse_reply(narr_stdout)
    if narr_data and "narration" in narr_data:
        narration = str(narr_data["narration"])
        not_checked = narr_data.get("not_checked") or None
    else:
        narration = narr_raw
        not_checked = None

    return {
        "question": question,
        "steps": steps,
        "narration": narration,
        "not_checked": not_checked,
        "cost_note": _cost_note(n_calls),
    }


def _rows_table_html(result):
    thead = "".join(f"<th>{_e(c)}</th>" for c in result.columns)
    body = "".join(
        "<tr>" + "".join(f"<td>{_e(v)}</td>" for v in row) + "</tr>"
        for row in result.rows
    )
    return f"<table><thead><tr>{thead}</tr></thead><tbody>{body}</tbody></table>"


def render_transcript_html(turn):
    """Render one turn as mockup.html's `.msg` pair: the question, then
    Claude's labelled steps in the order they happened, then narration -
    never narration first with the evidence beneath it.
    """
    html_parts = [
        f'<div class="msg you"><div class="who">You</div>'
        f'<div class="bub">{_e(turn["question"])}</div></div>',
        '<div class="msg"><div class="who">Claude</div>',
    ]
    for step in turn["steps"]:
        kind = step["kind"]
        if kind == "sql":
            html_parts.append(f'<div class="step"><div class="t">Ran SQL</div><pre>{_e(step["sql"])}</pre></div>')
        elif kind == "rows":
            result = step["result"]
            html_parts.append(
                f'<div class="step"><div class="t">Rows &mdash; {len(result.rows)} returned</div>'
                f'{_rows_table_html(result)}</div>'
            )
        elif kind == "error":
            html_parts.append(f'<div class="step"><div class="t">SQL error</div><pre>{_e(step["message"])}</pre></div>')
        elif kind == "raw":
            html_parts.append(f'<div class="step"><div class="t">Unparseable reply</div><pre>{_e(step["text"])}</pre></div>')
        elif kind == "read":
            note = " (truncated)" if step.get("truncated") else ""
            html_parts.append(
                f'<div class="step"><div class="t">Read <code>{_e(step["path"])}</code>{note}</div>'
                f'<pre>{_e(step["content"])}</pre></div>'
            )
        elif kind == "read_error":
            html_parts.append(
                f'<div class="step"><div class="t">Read refused: <code>{_e(step["path"])}</code></div>'
                f'<pre>{_e(step["message"])}</pre></div>'
            )

    narration_html = _e(turn["narration"]).replace("\n", "<br>")
    if turn.get("not_checked"):
        narration_html += f'<br><br><b>What I did not check:</b> {_e(turn["not_checked"])}'
    html_parts.append(f'<p class="narr">{narration_html}</p></div>')
    return "".join(html_parts)
