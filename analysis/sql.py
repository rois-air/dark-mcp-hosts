"""Read-only SQL query path - the engine behind every "show the query" block
in mockup.html, and the execution engine the chat (D15) drives.

Read-only via sqlite's own `mode=ro` URI, the native way to make a write
fail, so there is no bespoke keyword blocklist for a WITH/ATTACH/PRAGMA
clause to sneak past. `PRAGMA query_only = ON` is set as well, since
`mode=ro` alone still lets an INSERT/CREATE land on a database an ATTACH
statement opens fresh - query_only extends the write-ban to every attached
database, and a minimal authorizer denies ATTACH/DETACH outright so a chat-
supplied query can never touch a second file at all (an ATTACH that only
fails to write would still have touched disk to create the empty file).

stdlib only: sqlite3 plus plain string formatting. No network primitive
anywhere in this module.
"""
import collections
import sqlite3
import time

from . import load

ROW_LIMIT = 1000

# D55: a WITH RECURSIVE query with no terminating condition hangs the thread
# that runs it - a SIGALRM cannot fire inside `sqlite3_step` (it's a C call
# holding the GIL), so the usual timeout-by-signal trick doesn't reach it.
# sqlite3's own progress handler DOES fire between opcodes, mid-query - this
# is the one hook that can actually abort a runaway query from inside it.
DEFAULT_DEADLINE_SECONDS = 5.0
_PROGRESS_HANDLER_OPCODE_INTERVAL = 1000

QueryResult = collections.namedtuple("QueryResult", ["columns", "rows", "truncated"])


class QueryTimeout(Exception):
    """`run_sql` aborted a query that ran past its deadline."""


# D57: `PRAGMA database_list` discloses the absolute on-disk path of the
# census db to the untrusted model, and `fts3_tokenizer('simple')` returns a
# raw heap pointer through this read-only boundary (both confirmed live -
# neither is blocked by `mode=ro`/`query_only`, since neither is a write).
# Denied by name at the authorizer rather than by a bespoke SQL-text
# blocklist, the same way ATTACH/DETACH already are.
_DENIED_PRAGMAS = {"database_list"}
_DENIED_FUNCTIONS = {"fts3_tokenizer"}


def _authorizer(action, arg1, arg2, dbname, source):
    if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_PRAGMA and (arg1 or "").lower() in _DENIED_PRAGMAS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _DENIED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def run_sql(query, db_path=None, row_limit=ROW_LIMIT, deadline_seconds=DEFAULT_DEADLINE_SECONDS, time_fn=time.monotonic):
    """Run `query` read-only against `db_path` (default: the census db).

    Fetches one row past `row_limit` to detect truncation without needing a
    second COUNT(*) query, then trims back to `row_limit`.

    `time_fn` is injectable (CLAUDE.md: never sleep on real time in a test)
    - a query that runs past `deadline_seconds`, measured by `time_fn`, is
    interrupted via sqlite3's progress handler and raises `QueryTimeout`
    rather than hanging the thread indefinitely.
    """
    db_path = db_path or load.DB_PATH
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.set_authorizer(_authorizer)
        deadline = time_fn() + deadline_seconds

        def _progress_handler():
            return 1 if time_fn() >= deadline else 0

        conn.set_progress_handler(_progress_handler, _PROGRESS_HANDLER_OPCODE_INTERVAL)
        try:
            cur = conn.execute(query)
            columns = [d[0] for d in cur.description] if cur.description else []
            rows = cur.fetchmany(row_limit + 1)
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise QueryTimeout(f"query aborted after exceeding its {deadline_seconds}s deadline") from exc
            raise
        truncated = len(rows) > row_limit
        if truncated:
            rows = rows[:row_limit]
        return QueryResult(columns, rows, truncated)
    finally:
        conn.close()


def format_table(result):
    """Plain-text table. NULL renders as the literal `NULL`, distinguishable
    from an empty string, which renders as nothing between the separators."""
    def cell(value):
        return "NULL" if value is None else str(value)

    str_rows = [[cell(v) for v in row] for row in result.rows]
    widths = [len(c) for c in result.columns]
    for row in str_rows:
        for i, v in enumerate(row):
            widths[i] = max(widths[i], len(v))

    def render(cells):
        return " | ".join(c.ljust(w) for c, w in zip(cells, widths))

    lines = [render(result.columns), "-+-".join("-" * w for w in widths)]
    lines.extend(render(row) for row in str_rows)
    if result.truncated:
        lines.append(f"... truncated to {len(result.rows)} rows")
    return "\n".join(lines)
