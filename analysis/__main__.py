"""CLI: python -m analysis load [snapshot-id] [--with-captures]
       python -m analysis sql "select ..."

Omit snapshot-id to discover and load every snapshot under snapshots/.
"""
import argparse
import os
import sqlite3
import sys

from . import load, sql


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m analysis")
    sub = parser.add_subparsers(dest="command", required=True)

    load_p = sub.add_parser("load", help="load snapshot(s) into analysis-db/census.sqlite")
    load_p.add_argument("snapshot_id", nargs="?", help="omit to load every snapshot under snapshots/")
    load_p.add_argument("--with-captures", action="store_true")

    sql_p = sub.add_parser("sql", help="run a read-only query against analysis-db/census.sqlite")
    sql_p.add_argument("query")

    args = parser.parse_args(argv)

    if args.command == "load":
        snapshot_ids = [args.snapshot_id] if args.snapshot_id else load.discover_snapshot_ids()
        for snapshot_id in snapshot_ids:
            snapshot_dir = os.path.join(load.SNAPSHOTS_ROOT, snapshot_id)
            report = load.load_snapshot(snapshot_dir, load.DB_PATH, with_captures=args.with_captures)
            for note in report.notes:
                print(f"note: {note}", file=sys.stderr)
            print(f"loaded {snapshot_id} -> {load.DB_PATH}")
    elif args.command == "sql":
        try:
            result = sql.run_sql(args.query)
        except sqlite3.Error as exc:
            print(f"sql error: {exc}", file=sys.stderr)
            sys.exit(1)
        print(sql.format_table(result))


if __name__ == "__main__":
    main()
