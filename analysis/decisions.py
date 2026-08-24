"""R01: the review decision store.

A reviewer's decision must survive a pipeline re-run and must never
reappear unchanged once resolved, so it cannot live in the per-run "runs"
tree - that tree is per-run and this layer is forbidden to write to it anyway.
It lives beside the sqlite database it is opened against - by default
`analysis-db/`, the only writable path this layer has, but never a literal
resolved against the process working directory: `decisions.jsonl` always
sits in the same directory as `db_path`, so the table and its export can
never become two different stores.

`write_decision` is the ONLY writer: every call inserts one row into
`review_decision`, appends one line to `decisions.jsonl`, and only then
commits - all inside the same transaction window. A jsonl append that
fails (unwritable directory, full disk) rolls the insert back with it, and
a commit that fails after a successful append undoes that append too, so
no decision ever reaches one store without reaching the other, because
there is exactly one function that writes to either.

The read side (`read_decision`, `read_history`) opens the database
read-only and never issues a schema-modifying statement - a GET must not
mutate the schema of whatever database it is pointed at, and an absent
decision table reads as "no decision recorded", not as an error.

A NULL host is a real key, not a missing one - 533 of 571 review rows in
the 2026-08-22 arms carry host NULL. sqlite's UNIQUE treats two NULLs in a
unique index as DISTINCT, so `UNIQUE(target_id, host)` would let both rows
live. `host_key` (`host`, or `''` when host is NULL) is what the partial
unique index and the live-row lookup both key on instead.

Never UPDATE a decided row in place: superseding writes a new row and sets
the old row's `superseded_by` to the new row's id, so history is
reconstructable from the table alone.

stdlib only: json, os, sqlite3.
"""
import json
import os
import sqlite3

from . import load

DB_DIR = load.DB_DIR
DB_PATH = load.DB_PATH
JSONL_PATH = os.path.join(DB_DIR, "decisions.jsonl")

VALID_VERDICTS = {"confirmed", "rejected", "unknown"}

# R07: the reviewer's identity is the operator's configured contact, read
# from the environment rather than typed per decision - and the console must
# never print the literal value it reads here (CLAUDE.md's contact-address
# guard), only the fact that it is configured.
REVIEWER_ENV_VAR = "DARKHOSTS_REVIEWER_CONTACT"


def configured_reviewer():
    return os.environ.get(REVIEWER_ENV_VAR)


class DecisionError(ValueError):
    """Raised before anything is written - the store is left unchanged."""


def _host_key(host):
    return host if host is not None else ""


def _default_jsonl_path(db_path):
    """R18/F13: the export always lives beside the database it exports, so
    the table and the export are the same store even when a caller (a test,
    the server) points `db_path` somewhere other than the package default -
    never resolved against the process working directory."""
    return os.path.join(os.path.dirname(db_path) or ".", "decisions.jsonl")


def _open_readonly(db_path):
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def _table_exists(conn, name):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def ensure_schema(conn):
    """Idempotent - safe to call on every write, same convention as
    load.py's `_ensure_load_exclusions_table`."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS review_decision (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_id TEXT NOT NULL,
            host TEXT,
            host_key TEXT NOT NULL,
            verdict TEXT NOT NULL,
            reason TEXT,
            reviewer TEXT,
            ts TEXT NOT NULL,
            run_id TEXT,
            superseded_by INTEGER
        )"""
    )
    # Partial unique index: only LIVE rows (superseded_by IS NULL) are
    # constrained, so a supersede is a plain insert + one UPDATE, never a
    # DELETE - the enforcement and the history live in the same index.
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_review_decision_live "
        "ON review_decision (target_id, host_key) WHERE superseded_by IS NULL"
    )


def write_decision(
    target_id, host, verdict, reason, reviewer, ts, run_id,
    db_path=None, jsonl_path=None,
):
    """Insert one review_decision row and append one decisions.jsonl line.

    Supersedes the previously-live row for (target_id, host), if any.
    Raises DecisionError - store unchanged - for an unknown verdict or a
    rejection with no reason.
    """
    if verdict not in VALID_VERDICTS:
        raise DecisionError(
            f"unknown verdict {verdict!r}, must be one of {sorted(VALID_VERDICTS)}"
        )
    if verdict == "rejected" and not (reason or "").strip():
        raise DecisionError("a rejection requires a non-empty reason")

    db_path = db_path or DB_PATH
    jsonl_path = jsonl_path or _default_jsonl_path(db_path)
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)

    host_key = _host_key(host)
    conn = sqlite3.connect(db_path)
    jsonl_prev_size = None
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN")
        ensure_schema(conn)
        row = conn.execute(
            "SELECT id FROM review_decision "
            "WHERE target_id=? AND host_key=? AND superseded_by IS NULL",
            (target_id, host_key),
        ).fetchone()
        previous_id = row[0] if row else None

        # The partial unique index only constrains LIVE rows, so the
        # previous row must stop being live (superseded_by set to a
        # placeholder) BEFORE the new live row is inserted, or the insert
        # collides with the row it is about to replace. The placeholder is
        # overwritten with the real new_id once it exists.
        if previous_id is not None:
            conn.execute(
                "UPDATE review_decision SET superseded_by=-1 WHERE id=?",
                (previous_id,),
            )

        cur = conn.execute(
            "INSERT INTO review_decision "
            "(target_id, host, host_key, verdict, reason, reviewer, ts, run_id, superseded_by) "
            "VALUES (?,?,?,?,?,?,?,?,NULL)",
            (target_id, host, host_key, verdict, reason, reviewer, ts, run_id),
        )
        new_id = cur.lastrowid
        if previous_id is not None:
            conn.execute(
                "UPDATE review_decision SET superseded_by=? WHERE id=?",
                (new_id, previous_id),
            )

        # F16: the export happens INSIDE the still-open transaction, before
        # the commit - so a failed append (unwritable directory, full disk)
        # rolls the insert back with it instead of leaving a committed row
        # with no corresponding exported line. Nothing above this point has
        # touched disk outside the db's own journal.
        record = {
            "id": new_id, "target_id": target_id, "host": host, "verdict": verdict,
            "reason": reason, "reviewer": reviewer, "ts": ts, "run_id": run_id,
            "supersedes": previous_id,
        }
        os.makedirs(os.path.dirname(jsonl_path) or ".", exist_ok=True)
        jsonl_prev_size = os.path.getsize(jsonl_path) if os.path.exists(jsonl_path) else 0
        with open(jsonl_path, "a") as f:
            f.write(json.dumps(record) + "\n")

        conn.commit()
    except BaseException:
        conn.rollback()
        # The append can only have happened after jsonl_prev_size was set -
        # if the transaction still didn't make it to a commit (e.g. the
        # commit itself failed after a successful append), the appended
        # line is undone too, so the table and the export never diverge in
        # either direction.
        if jsonl_prev_size is not None and os.path.exists(jsonl_path):
            with open(jsonl_path, "r+") as f:
                f.truncate(jsonl_prev_size)
        raise
    finally:
        conn.close()

    return new_id


def decision_store_stamp(conn):
    """R14: a monotonic property of the store itself, for callers (the page
    cache) that cannot trust the db file's mtime/size to move on a write -
    under WAL, a long-lived reader connection elsewhere in the process
    blocks the checkpoint that would otherwise update the main file. `id`
    is AUTOINCREMENT and never reused, even across a supersede (which is an
    UPDATE on the old row plus an INSERT of a new one), so its maximum only
    ever grows, once per successful `write_decision` call. Returns 0 before
    the table exists or before any decision has been recorded."""
    try:
        row = conn.execute("SELECT MAX(id) FROM review_decision").fetchone()
    except sqlite3.OperationalError:
        return 0
    return row[0] or 0


def read_decision(target_id, host, db_path=None):
    """The live (non-superseded) decision for (target_id, host), or None -
    the console's read side of the store, used to show a reviewer their own
    recorded verdict without re-deriving anything. Opens the database
    read-only (sqlite's `mode=ro` URI, same convention as `load.py`'s
    reader) and never issues a schema-modifying statement - R18/F15: a GET
    must not mutate the schema of whatever database it is pointed at, and
    must not raise just because that database happens to be unwritable. No
    decision table at all, or no matching row, are both a real, common
    answer (`None`), not an error. Never creates the DB file (a bare
    `sqlite3.connect` on a missing path would) - no decision has ever been
    recorded is likewise a real, common answer."""
    db_path = db_path or DB_PATH
    if not os.path.exists(db_path):
        return None
    conn = _open_readonly(db_path)
    try:
        if not _table_exists(conn, "review_decision"):
            return None
        row = conn.execute(
            "SELECT verdict, reason, reviewer, ts, run_id FROM review_decision "
            "WHERE target_id=? AND host_key=? AND superseded_by IS NULL",
            (target_id, _host_key(host)),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return {
        "verdict": row[0], "reason": row[1], "reviewer": row[2],
        "ts": row[3], "run_id": row[4],
    }


def read_history(target_id, host, db_path=None):
    """R09: every decision ever recorded for (target_id, host), live or
    superseded, oldest first - the audit trail `write_decision`'s
    supersede-chain leaves behind. Same read-only, schema-preserving,
    no-DB-file-created convention as `read_decision`: no history is a real,
    common answer (`[]`), not an error."""
    db_path = db_path or DB_PATH
    if not os.path.exists(db_path):
        return []
    conn = _open_readonly(db_path)
    try:
        if not _table_exists(conn, "review_decision"):
            return []
        rows = conn.execute(
            "SELECT id, verdict, reason, reviewer, ts, run_id, superseded_by "
            "FROM review_decision WHERE target_id=? AND host_key=? ORDER BY id",
            (target_id, _host_key(host)),
        ).fetchall()
    finally:
        conn.close()
    return [
        {
            "id": r[0], "verdict": r[1], "reason": r[2], "reviewer": r[3],
            "ts": r[4], "run_id": r[5], "superseded_by": r[6],
        }
        for r in rows
    ]
