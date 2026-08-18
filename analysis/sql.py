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

from . import load

ROW_LIMIT = 1000

QueryResult = collections.namedtuple("QueryResult", ["columns", "rows", "truncated"])


def _deny_attach(action, arg1, arg2, dbname, source):
    if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def run_sql(query, db_path=None, row_limit=ROW_LIMIT):
    """Run `query` read-only against `db_path` (default: the census db).

    Fetches one row past `row_limit` to detect truncation without needing a
    second COUNT(*) query, then trims back to `row_limit`.
    """
    db_path = db_path or load.DB_PATH
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.set_authorizer(_deny_attach)
        cur = conn.execute(query)
        columns = [d[0] for d in cur.description] if cur.description else []
        rows = cur.fetchmany(row_limit + 1)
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
