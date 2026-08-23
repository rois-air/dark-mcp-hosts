"""CLI: python -m analysis load [snapshot-id] [--with-captures]
       python -m analysis sql "select ..."
       python -m analysis serve [--port N] [--db PATH] [--snapshots-root PATH]

Omit snapshot-id to discover and load every snapshot under snapshots/.
"""
import argparse
import errno
import os
import pathlib
import sqlite3
import sys

from . import load, server, sql

# D33: default the watcher to the repo's own watch/ - this dir does not
# exist yet in a fresh checkout, which is exactly the "directory absent"
# case funnel.py's _watch_absence_reason names distinctly from "not
# configured" (an explicit --watch-dir "") and "configured but empty" (the
# dir exists with zero runs in it).
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_WATCH_DIR = str(REPO_ROOT / "watch")
# R03: same "doesn't exist in a fresh checkout" convention as DEFAULT_WATCH_DIR -
# review.discover_run_dirs treats an absent runs/ as zero runs configured, not
# an error.
DEFAULT_RUNS_DIR = str(REPO_ROOT / "runs")


def _build_parser():
    parser = argparse.ArgumentParser(prog="python -m analysis")
    sub = parser.add_subparsers(dest="command", required=True)

    load_p = sub.add_parser("load", help="load snapshot(s) into analysis-db/census.sqlite")
    load_p.add_argument("snapshot_id", nargs="?", help="omit to load every snapshot under snapshots/")
    load_p.add_argument("--with-captures", action="store_true")

    sql_p = sub.add_parser("sql", help="run a read-only query against analysis-db/census.sqlite")
    sql_p.add_argument("query")

    serve_p = sub.add_parser("serve", help="serve the dashboard on 127.0.0.1")
    serve_p.add_argument("--port", type=int, default=server.DEFAULT_PORT)
    serve_p.add_argument("--db", default=None)
    serve_p.add_argument("--snapshots-root", default=None)
    serve_p.add_argument(
        "--watch-dir", default=DEFAULT_WATCH_DIR,
        help=f"directory of watch/<date>.json runs (default: {DEFAULT_WATCH_DIR}; "
        "pass '' for explicitly not configured)",
    )
    serve_p.add_argument(
        "--runs-dir", default=DEFAULT_RUNS_DIR,
        help=f"directory of pipeline run directories for /review (default: {DEFAULT_RUNS_DIR}; "
        "pass '' for explicitly not configured)",
    )
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "load":
        if args.snapshot_id:
            # Asked for by name: the error is not softened into a skip.
            snapshot_dir = os.path.join(load.SNAPSHOTS_ROOT, args.snapshot_id)
            report = load.load_snapshot(snapshot_dir, load.DB_PATH, with_captures=args.with_captures)
            for note in report.notes:
                print(f"note: {note}", file=sys.stderr)
            print(f"loaded {args.snapshot_id} -> {load.DB_PATH}")
        else:
            # Whole-census load: one unloadable snapshot must not abort the
            # rest. load_all already recorded its reason in the DB.
            reports = load.load_all(load.DB_PATH, with_captures=args.with_captures)
            any_failed = False
            for snapshot_id, report in reports.items():
                if isinstance(report, load.LoadError):
                    any_failed = True
                    print(f"error: {snapshot_id} did not load: {report}", file=sys.stderr)
                    continue
                for note in report.notes:
                    print(f"note: {note}", file=sys.stderr)
                print(f"loaded {snapshot_id} -> {load.DB_PATH}")
            if any_failed:
                sys.exit(1)
    elif args.command == "sql":
        try:
            result = sql.run_sql(args.query)
        except sqlite3.Error as exc:
            print(f"sql error: {exc}", file=sys.stderr)
            sys.exit(1)
        print(sql.format_table(result))
    elif args.command == "serve":
        try:
            running = server.make_server(
                args.port, args.db, args.snapshots_root, args.watch_dir, runs_dir=args.runs_dir,
            )
        except server.MissingDatabaseError as exc:
            print(f"no database at {exc.db_path} - run: python -m analysis load", file=sys.stderr)
            sys.exit(1)
        except server.StaleMaterialisationError as exc:
            print(
                f"{exc.db_path} predates the materialised inventory tables (D18) - "
                "run: python -m analysis load",
                file=sys.stderr,
            )
            sys.exit(1)
        except OSError as exc:
            message = f"cannot bind 127.0.0.1:{args.port}: {exc}"
            if exc.errno == errno.EADDRINUSE:
                message += (
                    "\nreuse is off on purpose (D07) so a taken port refuses "
                    "rather than silently sharing; a socket from a server "
                    "killed moments ago lingers in TIME_WAIT for roughly a "
                    "minute during that window - wait it out, or pass --port "
                    "to use a different port right now"
                )
            print(message, file=sys.stderr)
            sys.exit(1)
        print(f"serving on http://127.0.0.1:{args.port}/", file=sys.stderr)
        try:
            running.serve_forever()
        finally:
            running.server_close()


if __name__ == "__main__":
    main()
