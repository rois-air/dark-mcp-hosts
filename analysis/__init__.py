"""Read-only analysis layer over frozen census snapshots (snapshots/<id>/).

Loads every snapshot into ONE sqlite database, analysis-db/census.sqlite,
rather than one database per snapshot - see DASHBOARD.md for why (SQL can't
join across per-file databases, ATTACH caps at 10, and a new arm would mean
a new schema to query against).

Opens no socket, and this package's own files (load.py, __main__.py) import
nothing beyond the stdlib. See DASHBOARD.md for the design decisions behind
this package.
"""
