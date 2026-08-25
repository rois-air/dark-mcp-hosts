"""D15/D16/D27/RV15: the chat panel in mockup.html's #drill - the model picks,
per question, between WRITING SQL and READING one repo file as peer tools
(neither is the default move - many real questions, including the ones asked
during this project's own design sessions, are answered by reading
s3_classify.py or platforms.py rather than by querying), and this module is
the only thing that ever RUNS either.

Two `claude` subprocess calls per turn, never more:

 1. given the question, the live schema and the option to name one file to
    read, the model replies with the SQL to run and/or the file to read -
    it never sees a row of data or file content at this point, only table/
    view definitions;
 2. given that SQL, the rows D05's read-only path actually returned (capped
    independently of the row limit shown to the reader - see
    EVIDENCE_ROW_LIMIT), and any file content D16's fs_read.read_file
    returned, the model replies with narration grounded in that evidence,
    plus an optional `not_checked` line naming what it does not settle.

The transcript this produces is rendered as ordered steps - Ran SQL, then
Rows, then narration - never narration first with evidence beneath it,
which is the whole point: every sentence stays pinned to a query and rows
the reader can see, copy and re-run.

`_parse_reply` never raises. Stage 5 uses this exact envelope
(`claude -p ... --output-format json`, whose `result` is a JSON *string*)
and fails to parse it on 100% of records in one arm while the envelope
itself is fine - so a code-fenced reply, a reply with a prose preamble, and
a reply that never contains JSON at all are all first-class outcomes here,
never an exception. On the unparseable path the raw reply is shown as
evidence, never promoted into the narration slot - that would render the
same unparsed string twice, once as evidence and once as if it were an
authoritative answer.

The prompt travels on stdin (`claude -p -`), not argv: a 1000-row result
serialised into an argv element measures past Linux's ARG_MAX comfortably
(low megabytes), which stdin has no such ceiling for.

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

# The rows table shown to the reader is capped by sql.ROW_LIMIT (1000). What
# is fed to the model as evidence is capped separately and much lower - a
# reader can scan a wide table, a model call cannot usefully reason over
# thousands of rows and paying to send them is wasted cost.
EVIDENCE_ROW_LIMIT = 50

# D55: the `claude` subprocess call had no timeout at all, so a hung/slow
# call (a stalled network path on the anthropic API side, a bad terminal)
# pinned this thread indefinitely - the same failure class run_sql's own
# deadline guards against. A chat turn makes at most two of these calls.
CLAUDE_TIMEOUT_SECONDS = 60

_NOT_CHECKED_NO_QUERY = (
    "the model did not name a query or file to check, so nothing here is "
    "verified against the data"
)
_NOT_CHECKED_SQL_ERROR = "the query failed to run, so nothing here is checked against the data"
_NOT_CHECKED_UNPARSEABLE_NARRATION = (
    "the model's narration reply could not be parsed, so what it did or did "
    "not check is unknown"
)
_UNPARSEABLE_NARRATION = (
    "The model's reply could not be parsed as JSON. The raw reply is shown "
    "above as evidence instead of being treated as an answer."
)
# RV15 req3: a question genuinely answerable from neither tool must be able
# to say so plainly, without the model inventing a query for appearance's
# sake. This is the fallback wording ONLY when the model's reply parsed to a
# valid JSON object that named neither "sql" nor "read" nor a "note"
# explaining why - a real parse failure still uses _UNPARSEABLE_NARRATION
# above, because that reply was never a deliberate, legible decision.
_NO_TOOL_NARRATION = (
    "The model determined this question is not answerable from a query or "
    "a file read."
)

_FENCE_RE = re.compile(r"```[^\n`]*\n(.*?)```", re.DOTALL)


class ClaudeCallError(Exception):
    """A `claude` subprocess call could not be completed - binary missing,
    non-zero exit, or no stdout at all. Always caught inside ask(); this
    module never lets a subprocess failure raise out of a chat turn."""


def _e(value):
    return html.escape(str(value)) if value is not None else ""


def _run_claude(prompt, run_fn):
    """Run one `claude -p -` call with `prompt` on stdin (never argv - see
    module docstring). Raises ClaudeCallError - never anything else - for a
    missing binary, a non-zero exit, a timeout or a None stdout, always
    carrying stderr when there is any."""
    run_fn = run_fn or subprocess.run
    argv = ["claude", "-p", "-", "--model", "sonnet", "--output-format", "json"]
    try:
        proc = run_fn(argv, input=prompt, capture_output=True, text=True, timeout=CLAUDE_TIMEOUT_SECONDS)
    except FileNotFoundError as exc:
        raise ClaudeCallError(f"the claude binary could not be found: {exc}") from None
    except subprocess.TimeoutExpired as exc:
        raise ClaudeCallError(f"claude did not respond within {CLAUDE_TIMEOUT_SECONDS}s: {exc}") from None
    returncode = getattr(proc, "returncode", 0) or 0
    if returncode:
        stderr = (getattr(proc, "stderr", "") or "").strip()
        detail = f": {stderr}" if stderr else ""
        raise ClaudeCallError(f"claude exited {returncode}{detail}")
    if proc.stdout is None:
        raise ClaudeCallError("claude produced no output")
    return proc.stdout


def _balanced_brace_spans(text):
    """Every top-level `{...}` span in `text`, found by brace-depth
    counting rather than a greedy `\\{.*\\}` regex - the regex spans from
    the first `{` to the LAST `}` in the whole text, so a stray brace in a
    trailing prose postamble silently swallows it into the "JSON" and
    breaks the parse."""
    spans = []
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth > 0:
            depth -= 1
            if depth == 0 and start is not None:
                spans.append(text[start:i + 1])
                start = None
    return spans


def _candidates(text):
    """Every plausible JSON span in `text`, in the order to try them: each
    fenced block (there may be more than one - e.g. a ```sql fence with the
    raw query followed by a ```json fence with the actual reply, where only
    the second is JSON), then every balanced-brace span, then the raw text
    itself as a last resort."""
    out = [m.group(1).strip() for m in _FENCE_RE.finditer(text)]
    out.extend(_balanced_brace_spans(text))
    out.append(text)
    return out


def _parse_reply(stdout):
    """Unwrap the `claude -p ... --output-format json` envelope and parse
    its `result` as a JSON object, trying every candidate span in turn.
    Returns (data, raw_text): `data` is None - never a raised exception -
    if no candidate parsed to a JSON object, and `raw_text` is always
    available so the caller can surface it instead.
    """
    try:
        envelope = json.loads(stdout)
        result = envelope["result"] if isinstance(envelope, dict) and "result" in envelope else envelope
        raw = result if isinstance(result, str) else json.dumps(result)
    except (json.JSONDecodeError, TypeError):
        raw = stdout

    for candidate in _candidates(raw):
        try:
            data = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(data, dict):
            return data, raw
    return None, raw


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


def _tool_choice_prompt(question, schema_text):
    return (
        "You are the first half of a read-only chat over a recon database. "
        "You have two PEER tools - pick whichever actually answers the "
        "question, both, or neither; neither one is the default move:\n\n"
        "- Write one read-only SQL query. You do not see any row yourself "
        "here - the server runs it read-only, and a follow-up turn will "
        "show you exactly the rows it returned.\n"
        "- Name ONE file in this repo to have read. Use this when the "
        "question is about how the code or docs decide something (e.g. how "
        "a classification rule works) rather than about the data itself - "
        "the server reads it, you never get a shell. A file read is "
        "exactly as checked an answer as a query is.\n\n"
        f"Schema:\n{schema_text}\n\nQuestion: {question}\n\n"
        "Reply with ONLY a JSON object with keys: "
        '"sql" (string, a single read-only SELECT statement, omit if not '
        'needed), "read" (string, a repo-relative file path, omit if not '
        'needed), and "note" (string - use ONLY if you are naming neither '
        '"sql" nor "read": say plainly why this question is not answerable '
        "from a query or a file read. Never invent a query or name a file "
        'just to have named one.).'
    )


def _narration_prompt(question, query, evidence_result, evidence_capped, read_path=None, read_content=None):
    evidence = []
    if query:
        table_text = sql_mod.format_table(evidence_result)
        if evidence_capped:
            table_text += f"\n... only the first {len(evidence_result.rows)} rows were sent to you as evidence"
        evidence.append(f"SQL: {query}\nRows:\n{table_text}")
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


def _failure_turn(question, message, n_calls, steps=None):
    steps = list(steps or [])
    steps.append({"kind": "error", "message": message})
    return {
        "question": question,
        "steps": steps,
        "narration": f"The chat could not complete: {message}",
        "not_checked": None,
        "cost_note": _cost_note(n_calls),
    }


def ask(question, db_path=None, run_fn=None, row_limit=None, evidence_row_limit=None):
    """Run one chat turn. Returns a dict:
    `question`, `steps` (ordered list of {"kind": ...} dicts - "sql",
    "rows", "read", "error", "read_error", "raw" or "note"), `narration`,
    `not_checked` (or None) and `cost_note`. Never raises - on a bad or
    unparseable LLM reply, a missing `claude` binary, a non-zero exit or an
    oversized result - and never executes a query outside D05's read-only
    path.
    """
    db_path = db_path or load.DB_PATH
    evidence_row_limit = evidence_row_limit if evidence_row_limit is not None else EVIDENCE_ROW_LIMIT
    n_calls = 0

    try:
        sql_stdout = _run_claude(_tool_choice_prompt(question, _schema_text(db_path)), run_fn)
    except ClaudeCallError as exc:
        return _failure_turn(question, str(exc), n_calls)
    n_calls += 1
    sql_data, sql_raw = _parse_reply(sql_stdout)
    query = sql_data.get("sql") if sql_data else None
    read_path = sql_data.get("read") if sql_data else None
    note = sql_data.get("note") if sql_data else None
    has_query = isinstance(query, str) and bool(query.strip())
    has_read = isinstance(read_path, str) and bool(read_path.strip())

    if not has_query and not has_read:
        if sql_data is not None:
            # A reply that parsed cleanly but named neither tool is a
            # deliberate decision, not a parse failure - RV15 req3. Show the
            # model's own reason plainly rather than the generic
            # "could not be parsed" wording, which would misreport a clean
            # decline as a malformed reply.
            has_note = isinstance(note, str) and bool(note.strip())
            steps = [{"kind": "note", "text": note}] if has_note else []
            narration = note if has_note else _NO_TOOL_NARRATION
        else:
            steps = [{"kind": "raw", "text": sql_raw}]
            narration = _UNPARSEABLE_NARRATION
        return {
            "question": question,
            "steps": steps,
            "narration": narration,
            "not_checked": _NOT_CHECKED_NO_QUERY,
            "cost_note": _cost_note(n_calls),
        }

    steps = []
    result = None
    evidence_result = None
    evidence_capped = False
    if has_query:
        steps.append({"kind": "sql", "sql": query})
        try:
            result = sql_mod.run_sql(query, db_path=db_path, row_limit=row_limit or sql_mod.ROW_LIMIT)
        except (sqlite3.Error, sql_mod.QueryTimeout) as exc:
            steps.append({"kind": "error", "message": str(exc)})
            return {
                "question": question,
                "steps": steps,
                "narration": f"The query could not run: {exc}",
                "not_checked": _NOT_CHECKED_SQL_ERROR,
                "cost_note": _cost_note(n_calls),
            }
        evidence_capped = len(result.rows) > evidence_row_limit
        evidence_result = result._replace(rows=result.rows[:evidence_row_limit]) if evidence_capped else result
        steps.append({
            "kind": "rows",
            "result": result,
            "evidence_capped": evidence_capped,
            "evidence_row_limit": evidence_row_limit,
        })

    read_content = None
    if has_read:
        try:
            read_content, truncated = fs_read.read_file(read_path)
            steps.append({"kind": "read", "path": read_path, "content": read_content, "truncated": truncated})
        except fs_read.AccessDenied as exc:
            steps.append({"kind": "read_error", "path": read_path, "message": str(exc)})
            read_content = None

    try:
        narr_stdout = _run_claude(
            _narration_prompt(
                question,
                query if has_query else None,
                evidence_result,
                evidence_capped,
                read_path if has_read else None,
                read_content,
            ),
            run_fn,
        )
    except ClaudeCallError as exc:
        return _failure_turn(question, str(exc), n_calls, steps=steps)
    n_calls += 1
    narr_data, narr_raw = _parse_reply(narr_stdout)
    if narr_data and "narration" in narr_data:
        narration = str(narr_data["narration"])
        not_checked = narr_data.get("not_checked") or None
    else:
        steps.append({"kind": "raw", "text": narr_raw})
        narration = _UNPARSEABLE_NARRATION
        not_checked = _NOT_CHECKED_UNPARSEABLE_NARRATION

    return {
        "question": question,
        "steps": steps,
        "narration": narration,
        "not_checked": not_checked,
        "cost_note": _cost_note(n_calls),
    }


def _numeric_column_indices(rows, n_columns):
    """D42: the chat's SQL results are arbitrary, model-written queries -
    there is no fixed schema to declare numeric columns against up front, so
    a column is numeric here if every non-NULL value it returned is an
    int/float (never a bool - `_fmt_numeric`'s own convention, see
    cards.py). A column of all-NULL values is not treated as numeric."""
    indices = set()
    for i in range(n_columns):
        values = [row[i] for row in rows if row[i] is not None]
        if values and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values):
            indices.add(i)
    return indices


def _th(text, numeric):
    cls = ' class="n"' if numeric else ""
    return f"<th{cls}>{_e(text)}</th>"


def _td(value, numeric):
    cls = ' class="n"' if numeric else ""
    return f"<td{cls}>{_e(value)}</td>"


def _rows_table_html(result):
    numeric_cols = _numeric_column_indices(result.rows, len(result.columns))
    thead = "".join(_th(c, i in numeric_cols) for i, c in enumerate(result.columns))
    body = "".join(
        "<tr>" + "".join(_td(v, i in numeric_cols) for i, v in enumerate(row)) + "</tr>"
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
            notes = []
            if result.truncated:
                notes.append(f"capped at {len(result.rows)} rows shown - the query matched more")
            if step.get("evidence_capped"):
                notes.append(f"only the first {step['evidence_row_limit']} rows were sent to the model as evidence")
            notes_html = "".join(f'<div class="gloss">{_e(n)}</div>' for n in notes)
            html_parts.append(
                f'<div class="step"><div class="t">Rows &mdash; {len(result.rows)} returned</div>'
                f'{notes_html}{_rows_table_html(result)}</div>'
            )
        elif kind == "error":
            html_parts.append(f'<div class="step"><div class="t">SQL error</div><pre>{_e(step["message"])}</pre></div>')
        elif kind == "raw":
            html_parts.append(f'<div class="step"><div class="t">Unparseable reply</div><pre>{_e(step["text"])}</pre></div>')
        elif kind == "note":
            html_parts.append(
                f'<div class="step"><div class="t">Neither tool used</div><pre>{_e(step["text"])}</pre></div>'
            )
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
    html_parts.append(f'<p class="narr">{narration_html}</p>')
    html_parts.append(f'<div class="gloss">{_e(turn["cost_note"])}</div></div>')
    return "".join(html_parts)
