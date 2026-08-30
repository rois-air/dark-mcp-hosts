"""Load every frozen snapshot's stage files into ONE sqlite database.

Reads 01_seed.json / 02_captures.jsonl / 03_state.json / 04_verdicts.json
from snapshots/<id>/ and writes analysis-db/census.sqlite, tagging every row
with `snapshot` (the directory id) and `arm` (derived from MANIFEST.json).
Never touches the snapshot directory itself - snapshots are chmod a-w
including the directory, and SHA256SUMS must keep verifying, so the only
path ever opened for writing is under DB_DIR.

Reloading one snapshot is DELETE FROM <table> WHERE snapshot=? followed by
INSERT, inside a single transaction - a failure rolls the transaction back
and leaves every other snapshot's rows untouched. The very first write (the
database file does not exist yet) instead builds the schema in a tempfile
and os.replace()s it into place, so a failure while creating the file leaves
no partial database at all.

stdlib sqlite3 only: this repo has no venv and requirements.txt is httpx +
dnspython, so a new dependency here would turn every ralph story red until
someone hand-installs it.
"""
import hashlib
import json
import os
import sqlite3
import tempfile

from . import derive, inventory, pipeline_reader

SNAPSHOTS_ROOT = "snapshots"
DB_DIR = "analysis-db"
DB_PATH = os.path.join(DB_DIR, "census.sqlite")

# The key sets the loader expects on every row of each stage file. A row
# missing one of these is an error naming the key; a row carrying a key
# outside this set is collected and reported once at the end of load, never
# an abort - capture rows are legitimately heterogeneous and future stage
# files may grow fields these tables don't need yet.
SEED_KEYS = {
    "target_id", "authority", "port", "kind", "connect_ips", "paths",
    "aliases", "sources", "meta", "ssl",
}
STATE_KEYS = {
    "target_id", "host", "port", "resolution_status", "evidence",
    "dark_hosts", "liveness", "mcp_state", "framework", "cors_scope",
    "oauth_resource_metadata", "oauth_implied_host", "oauth_implied_path",
    "modern_supported_versions", "protocol_version",
    "protocol_version_source", "protocol_version_offered",
}
VERDICT_KEYS = {
    "target_id", "host", "resolution_status", "rdap_status", "judged_host",
    "verdict",
}
# Landed by the peer session after D01 shipped (s4_takeover.py's own
# provenance/checked_at fields) - optional rather than required so every
# already-committed 04_verdicts.json fixture keeps loading unchanged; a row
# missing either simply gets NULL in the verdicts table, not a LoadError.
VERDICT_OPTIONAL_KEYS = {"provenance", "checked_at"}
VERDICT_SUBKEYS = {"takeoverable", "method", "platform", "confidence", "review"}
CAPTURES_KEYS = {
    "target_id", "ip", "port", "host", "path", "final_host", "final_path",
    "method", "layer_reached", "http_status", "tier", "error", "cert_valid",
    "observed_at", "dns", "body_snippet", "headers",
}
_CAPTURES_WITH_ONLY_KEYS = {"supported_versions"}

# captures column order. dns is split into dns_status/dns_cname_chain;
# body_snippet is always accompanied by body_sha256/body_len (cheap
# equality of responses without carrying the text) - the table always has
# every column so the schema never depends on which flag a particular load
# used; body_snippet/supported_versions are simply NULL on a load that did
# not request them. headers is stored whole as JSON, but any
# equality/comparison code must use an explicit allowlist (server,
# content-type, www-authenticate) rather than the whole dict - Date, CF-Ray,
# Set-Cookie, X-Request-Id differ on every request and would report 100%
# distinct, concluding the opposite of the truth.
_CAPTURES_COLUMNS = (
    "target_id", "ip", "port", "host", "path", "final_host", "final_path",
    "method", "layer_reached", "http_status", "tier", "error", "cert_valid",
    "observed_at", "dns_status", "dns_cname_chain", "headers", "body_sha256",
    "body_len", "body_snippet", "supported_versions", "arm", "snapshot",
)
_CAPTURES_COL_TYPES = {
    "target_id": "TEXT", "ip": "TEXT", "port": "INTEGER", "host": "TEXT",
    "path": "TEXT", "final_host": "TEXT", "final_path": "TEXT", "method": "TEXT",
    "layer_reached": "TEXT", "http_status": "INTEGER", "tier": "TEXT",
    "error": "TEXT", "cert_valid": "INTEGER", "observed_at": "TEXT",
    "dns_status": "TEXT", "dns_cname_chain": "TEXT", "headers": "TEXT",
    "body_sha256": "TEXT", "body_len": "INTEGER", "body_snippet": "TEXT",
    "supported_versions": "TEXT", "arm": "TEXT", "snapshot": "TEXT",
}

# Stage files verified against SHA256SUMS (when present) and loaded on every
# call - captures are loaded (as body_sha256/body_len) whether or not
# --with-captures is passed, so its checksum is always checked too.
_CORE_STAGE_FILES = (
    "MANIFEST.json", "01_seed.json", "02_captures.jsonl", "03_state.json",
    "04_verdicts.json",
)


class LoadError(Exception):
    """A snapshot failed to load: a checksum mismatch or a missing required key."""


class LoadReport:
    def __init__(self):
        self.notes = []
        # (kind, key, value, status) - kind is 'checksum' (key=filename, value is
        # a json {"expected":.., "actual":..}, status is verified/mismatch/
        # not_verifiable) or 'source_count' (key=source, value=str(count), no status)
        self.provenance = []


def discover_snapshot_ids(root=None):
    """Snapshot ids are directory names under `root`, discovered fresh every
    call - never hardcoded, so a newly frozen arm needs no code change."""
    root = root or SNAPSHOTS_ROOT
    if not os.path.isdir(root):
        return []
    return sorted(
        name for name in os.listdir(root)
        if not name.startswith(".") and os.path.isdir(os.path.join(root, name))
    )


# D36: the mockup's matrix/legend labels ("08-13 host", "08-17 delta") never
# spell out a ~30-char snapshot id - a nickname is picked from a few known
# run-shape keywords the id's own words contain, defaulting to 'host' (the
# IP/host-keyed shape) when none match. Never a per-snapshot hardcoded
# lookup, so a newly frozen run still gets a sensible label with no code
# change.
_RUN_NICKNAME_KEYWORDS = ("delta", "registry", "web")


def short_run_label(snapshot):
    """'2026-08-13-shodan-censys-18085' -> '08-13 host' - the compact label
    every matrix axis / composition legend uses instead of the full
    snapshot id."""
    date = snapshot[5:10]
    words = snapshot.lower().split("-")
    nickname = next((kw for kw in _RUN_NICKNAME_KEYWORDS if kw in words), "host")
    return f"{date} {nickname}"


def is_web_delta_pair(snapshot_a, snapshot_b):
    """True for two DIFFERENT snapshots whose nicknames (see
    `short_run_label`) are exactly {web, delta} - the one overlap
    DASHBOARD.md and the mockup single out as low/zero BY CONSTRUCTION: a
    delta arm is selected to be precisely the names its paired web run did
    not have. Shared by runs.py's overlap-matrix cell shading and diff.py's
    zero-diff card, so the two screens name the same pair the same way
    rather than each guessing independently."""
    if snapshot_a == snapshot_b:
        return False
    nickname_a = short_run_label(snapshot_a).split(" ", 1)[1]
    nickname_b = short_run_label(snapshot_b).split(" ", 1)[1]
    return {nickname_a, nickname_b} == {"web", "delta"}


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _verify_checksums(snapshot_dir, files, report):
    sums_path = os.path.join(snapshot_dir, "SHA256SUMS")
    if not os.path.exists(sums_path):
        for name in files:
            path = os.path.join(snapshot_dir, name)
            actual = _sha256(path) if os.path.exists(path) else None
            report.provenance.append(("checksum", name, json.dumps({"expected": None, "actual": actual}), "not_verifiable"))
        return

    expected = {}
    with open(sums_path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            expected[name.strip()] = digest.strip()

    mismatches = []
    for name in files:
        path = os.path.join(snapshot_dir, name)
        exp = expected.get(name)
        actual = _sha256(path) if os.path.exists(path) else None
        if exp is None:
            status = "not_verifiable"
        elif actual == exp:
            status = "verified"
        else:
            status = "mismatch"
            mismatches.append(name)
        report.provenance.append(("checksum", name, json.dumps({"expected": exp, "actual": actual}), status))

    if mismatches:
        raise LoadError(
            f"SHA256SUMS mismatch in {snapshot_dir} for: {', '.join(sorted(mismatches))}"
        )


def _family(source):
    """Collapse a `<family>:<detail>` source to its family, on the colon only -
    never the underscore, so `censys_web` and `censys` stay distinct arms
    (hostname-keyed vs IP-keyed, different port coverage, different meta
    availability).
    """
    return source.split(":", 1)[0]


def _derive_arm(manifest, snapshot_dir):
    """A normalised, stable label - not a raw join of the source list.
    merge_targets unions provenance, so e.g. the registry arm carries eight
    `registry:*` sources for what is one arm; collapsing by family and
    de-duplicating yields `registry` instead of an eight-way join. Two
    snapshots of the same arm share a label on purpose (group-by-arm must
    merge them); anything snapshot-scoped is keyed by snapshot id, not arm.
    """
    seed = manifest.get("seed")
    if seed is None:
        raise LoadError(f"MANIFEST.json in {snapshot_dir} is missing key 'seed'")
    if "sources" in seed:
        families = {_family(s) for s in seed["sources"]}
    elif "source" in seed:
        families = {_family(seed["source"])}
    else:
        raise LoadError(
            f"MANIFEST.json in {snapshot_dir} 'seed' is missing key 'sources' (or legacy 'source')"
        )
    return "+".join(sorted(families))


def _source_count_rows(manifest):
    """The manifest's per-source target counts (freeze.py's `source_counts`,
    emitted beside `sources`), when present. Absent on the legacy snapshots -
    that absence is simply no rows, never an error.
    """
    counts = manifest.get("seed", {}).get("source_counts")
    if not counts:
        return []
    return [("source_count", source, str(count), None) for source, count in counts.items()]


def _code_commit_rows(manifest):
    """The manifest's `code_commit` (which commit of this repo produced the
    snapshot), when present - D11's single-run drilldown header names it.
    Absent is simply no row, never an error, same convention as
    `_source_count_rows`.
    """
    commit = manifest.get("code_commit")
    if not commit:
        return []
    return [("manifest", "code_commit", str(commit), None)]


def _load_json(path, context):
    if not os.path.exists(path):
        raise LoadError(f"{context}: file not found at {path}")
    with open(path) as f:
        return json.load(f)


def _check_keys(row, required, unknown_acc, context, allowed=None):
    missing = required - row.keys()
    if missing:
        raise LoadError(f"{context} missing required key(s): {', '.join(sorted(missing))}")
    unknown_acc.update(row.keys() - (allowed or required))


def _j(value):
    return None if value is None else json.dumps(value)


def _create_schema(conn):
    conn.execute(
        """CREATE TABLE seed (
            target_id TEXT, authority TEXT, port INTEGER, kind TEXT,
            connect_ips TEXT, paths TEXT, aliases TEXT, sources TEXT,
            meta TEXT, ssl TEXT, arm TEXT, snapshot TEXT,
            PRIMARY KEY (snapshot, target_id)
        )"""
    )
    conn.execute(
        """CREATE TABLE state (
            target_id TEXT, host TEXT, port INTEGER,
            resolution_status TEXT, evidence TEXT, dark_hosts TEXT,
            liveness TEXT, mcp_state TEXT, framework TEXT, cors_scope TEXT,
            oauth_resource_metadata TEXT, oauth_implied_host TEXT,
            oauth_implied_path TEXT, modern_supported_versions TEXT,
            protocol_version TEXT, protocol_version_source TEXT,
            protocol_version_offered TEXT, arm TEXT, snapshot TEXT,
            PRIMARY KEY (snapshot, target_id)
        )"""
    )
    conn.execute(
        """CREATE TABLE verdicts (
            target_id TEXT, host TEXT, resolution_status TEXT,
            rdap_status TEXT, judged_host TEXT, verdict_takeoverable INTEGER,
            verdict_method TEXT, verdict_platform TEXT, verdict_confidence TEXT,
            verdict_review INTEGER, provenance TEXT, checked_at TEXT,
            arm TEXT, snapshot TEXT,
            PRIMARY KEY (snapshot, target_id)
        )"""
    )
    coldefs = ", ".join(f"{c} {_CAPTURES_COL_TYPES[c]}" for c in _CAPTURES_COLUMNS)
    conn.execute(f"CREATE TABLE captures ({coldefs})")
    conn.execute(
        """CREATE TABLE provenance (
            kind TEXT, key TEXT, value TEXT, status TEXT, snapshot TEXT
        )"""
    )
    for table in ("seed", "state", "verdicts", "captures", "provenance"):
        conn.execute(f"CREATE INDEX idx_{table}_snapshot ON {table} (snapshot)")
    _create_supporting_indexes(conn)
    _ensure_load_exclusions_table(conn)


# D18: the join/group-by shape inventory.ensure_views' recursive SQL uses
# every time it runs - measured to take that view itself from 94.1s to 6.5s
# on the real census. `IF NOT EXISTS` so a database created before this
# story picks these up on its next reload rather than needing a rebuild.
def _create_supporting_indexes(conn):
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_captures_snapshot_target_observed "
        "ON captures (snapshot, target_id, observed_at)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_state_target_snapshot ON state (target_id, snapshot)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_verdicts_target_snapshot ON verdicts (target_id, snapshot)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_seed_target_snapshot ON seed (target_id, snapshot)")
    # D44: diff.py's HTTP_PATHS_SQL (WHERE snapshot=? AND layer_reached='http'
    # AND target_id IN (...)) selects only target_id/path - a covering index
    # in this exact column order lets sqlite answer it from the index alone,
    # never touching a `captures` table row. D32's own Learnings explicitly
    # declined this index as out of scope; D44 measured the full-scan
    # alternative at 892 MB of I/O across four snapshots and adds it.
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_captures_snapshot_layer_target_path "
        "ON captures (snapshot, layer_reached, target_id, path)"
    )


# D19: which snapshots `load_all` skipped and why, so the banner can name a
# known, permanent reason (e.g. "predates final_host/final_path") instead of
# rendering the same unexplained blank as a snapshot nobody has loaded yet.
# `IF NOT EXISTS` so a database created before this story picks it up on its
# next reload, same convention as the D18 indexes above.
def _ensure_load_exclusions_table(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS load_exclusions (snapshot TEXT PRIMARY KEY, reason TEXT)"
    )


def _record_exclusion(db_path, snapshot_id, reason):
    """Persist a snapshot's load failure to the DB itself - stdout is not
    enough, or the banner would have no way to distinguish 'known, permanent
    reason' from 'on disk, simply never loaded'."""
    if not os.path.exists(db_path):
        _create_fresh_db(db_path)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN")
        _ensure_load_exclusions_table(conn)
        conn.execute("DELETE FROM load_exclusions WHERE snapshot=?", (snapshot_id,))
        conn.execute("INSERT INTO load_exclusions VALUES (?,?)", (snapshot_id, reason))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _create_fresh_db(db_path):
    """Build a brand-new database (schema only) in a tempfile and
    os.replace() it into place, so a failure mid-creation leaves db_path
    absent rather than half-written."""
    parent = os.path.dirname(db_path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".tmp-", suffix=".sqlite")
    os.close(fd)
    try:
        conn = sqlite3.connect(tmp_path)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            _create_schema(conn)
            conn.commit()
        finally:
            conn.close()
        os.replace(tmp_path, db_path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def _iter_capture_rows(path, arm, snapshot_id, with_captures, unknown_acc):
    """Streams 02_captures.jsonl line by line - this file runs into the
    hundreds of MB, so unlike seed/state/verdicts (fully validated up front,
    then inserted) captures are validated and turned into insert tuples in
    one pass; a bad line raises before the surrounding transaction commits,
    so the database is left exactly as it was before this load (see
    load_snapshot).
    """
    if not os.path.exists(path):
        raise LoadError(f"02_captures.jsonl: file not found at {path}")
    allowed_keys = CAPTURES_KEYS | (_CAPTURES_WITH_ONLY_KEYS if with_captures else set())
    with open(path) as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as e:
                raise LoadError(f"02_captures.jsonl line {lineno}: invalid JSON ({e})")
            missing = CAPTURES_KEYS - row.keys()
            if missing:
                raise LoadError(
                    f"02_captures.jsonl line {lineno} missing required key(s): "
                    f"{', '.join(sorted(missing))}"
                )
            unknown_acc.update(row.keys() - allowed_keys)
            dns = row.get("dns") or {}
            body = row.get("body_snippet") or ""
            yield (
                row["target_id"], row["ip"], row["port"], row["host"], row["path"],
                row["final_host"], row["final_path"], row["method"],
                row["layer_reached"], row["http_status"], row["tier"], row["error"],
                None if row["cert_valid"] is None else int(row["cert_valid"]),
                row["observed_at"], dns.get("status"), _j(dns.get("cname_chain")),
                _j(row["headers"]),
                hashlib.sha256(body.encode("utf-8")).hexdigest(), len(body),
                body if with_captures else None,
                _j(row.get("supported_versions")) if with_captures else None,
                arm, snapshot_id,
            )


def load_snapshot(snapshot_dir, db_path=None, with_captures=False):
    """Load one snapshot directory into census.sqlite (or `db_path`), tagged
    with its own `snapshot` id and derived `arm`.

    Raises LoadError on a checksum mismatch or a missing required key -
    before anything is written. Returns a LoadReport with the provenance
    rows and any unknown-key notes.

    02_captures.jsonl is always loaded into the captures table, by default
    as body_sha256/body_len (equality of responses is all most callers
    need); with_captures=True additionally populates body_snippet and
    supported_versions.
    """
    db_path = db_path or DB_PATH
    snapshot_id = os.path.basename(os.path.normpath(snapshot_dir))
    report = LoadReport()

    manifest = _load_json(os.path.join(snapshot_dir, "MANIFEST.json"), "MANIFEST.json")
    arm = _derive_arm(manifest, snapshot_dir)
    report.provenance.extend(_source_count_rows(manifest))
    report.provenance.extend(_code_commit_rows(manifest))

    _verify_checksums(snapshot_dir, _CORE_STAGE_FILES, report)

    seed_rows = _load_json(os.path.join(snapshot_dir, "01_seed.json"), "01_seed.json")
    state_rows = _load_json(os.path.join(snapshot_dir, "03_state.json"), "03_state.json")
    verdict_rows = _load_json(os.path.join(snapshot_dir, "04_verdicts.json"), "04_verdicts.json")

    unknown = {
        "01_seed.json": set(), "03_state.json": set(), "04_verdicts.json": set(),
        "02_captures.jsonl": set(),
    }

    for row in seed_rows:
        _check_keys(row, SEED_KEYS, unknown["01_seed.json"], "01_seed.json row")
    for row in state_rows:
        _check_keys(row, STATE_KEYS, unknown["03_state.json"], "03_state.json row")
    for row in verdict_rows:
        _check_keys(
            row, VERDICT_KEYS, unknown["04_verdicts.json"], "04_verdicts.json row",
            allowed=VERDICT_KEYS | VERDICT_OPTIONAL_KEYS,
        )
        _check_keys(
            row["verdict"], VERDICT_SUBKEYS, unknown["04_verdicts.json"],
            "04_verdicts.json row.verdict",
        )

    if not os.path.exists(db_path):
        _create_fresh_db(db_path)

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN")
        _create_supporting_indexes(conn)
        _ensure_load_exclusions_table(conn)
        for table in ("seed", "state", "verdicts", "captures", "provenance"):
            conn.execute(f"DELETE FROM {table} WHERE snapshot=?", (snapshot_id,))
        # A snapshot that previously failed (recorded by load_all below) and
        # now loads cleanly is no longer excluded - drop the stale row rather
        # than let the banner keep citing a reason that no longer applies.
        conn.execute("DELETE FROM load_exclusions WHERE snapshot=?", (snapshot_id,))

        conn.executemany(
            "INSERT INTO seed VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    r["target_id"], r["authority"], r["port"], r["kind"],
                    _j(r["connect_ips"]), _j(r["paths"]), _j(r["aliases"]),
                    _j(r["sources"]), _j(r["meta"]), _j(r["ssl"]), arm, snapshot_id,
                )
                for r in seed_rows
            ],
        )
        conn.executemany(
            "INSERT INTO state VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    r["target_id"], r["host"], r["port"], r["resolution_status"],
                    _j(r["evidence"]), _j(r["dark_hosts"]), r["liveness"],
                    r["mcp_state"], r["framework"], r["cors_scope"],
                    r["oauth_resource_metadata"], r["oauth_implied_host"],
                    r["oauth_implied_path"], _j(r["modern_supported_versions"]),
                    r["protocol_version"], r["protocol_version_source"],
                    r["protocol_version_offered"], arm, snapshot_id,
                )
                for r in state_rows
            ],
        )
        conn.executemany(
            "INSERT INTO verdicts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    r["target_id"], r["host"], r["resolution_status"],
                    r["rdap_status"], r["judged_host"],
                    # The column still stores the old single boolean, and
                    # `is_claim` IS that boolean - so no migration. ponytail:
                    # the column conflates the two axes the way the field did;
                    # widen it to served + claimable_grade when a query needs
                    # to tell "nothing there" from "mechanism is open".
                    int(pipeline_reader.is_claim_any_shape(r["verdict"])), r["verdict"]["method"],
                    r["verdict"]["platform"], r["verdict"]["confidence"],
                    int(r["verdict"]["review"]), r.get("provenance"),
                    r.get("checked_at"), arm, snapshot_id,
                )
                for r in verdict_rows
            ],
        )
        conn.executemany(
            f"INSERT INTO captures VALUES ({','.join('?' * len(_CAPTURES_COLUMNS))})",
            _iter_capture_rows(
                os.path.join(snapshot_dir, "02_captures.jsonl"), arm, snapshot_id,
                with_captures, unknown["02_captures.jsonl"],
            ),
        )
        conn.executemany(
            "INSERT INTO provenance VALUES (?,?,?,?,?)",
            [(kind, key, value, status, snapshot_id) for kind, key, value, status in report.provenance],
        )
        # Every screen queries the inventory/derived tables, never the raw
        # tables directly - rebuild them here, inside the same transaction as
        # the base-table writes, so the persisted database a real
        # `python -m analysis load` produces is immediately queryable (not
        # just the in-test connections that call these by hand) and so a
        # failure anywhere above rolls back the materialised tables too,
        # never leaving them stale against fresh base rows (D18). The dedup
        # is cross-snapshot, so this rebuilds from ALL loaded snapshots'
        # rows every time - loading one snapshot cannot rebuild only its own
        # slice.
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()

    for fname, keys in unknown.items():
        if keys:
            report.notes.append(f"{fname}: unknown keys not loaded: {', '.join(sorted(keys))}")

    return report


def load_all(db_path=None, snapshots_root=None, with_captures=False):
    """Discover and load every snapshot under `snapshots_root`. Returns
    {snapshot_id: LoadReport | LoadError} - a whole-census load must not let
    one bad snapshot (a known, permanent schema difference, e.g. an arm that
    predates final_host/final_path) abort every other snapshot that CAN
    load. A snapshot whose load_snapshot call raises is recorded in the
    returned dict as the LoadError itself (never re-raised here) and its
    reason is persisted to load_exclusions so the banner can name it -
    calling load_snapshot directly for that snapshot id still raises,
    unchanged."""
    db_path = db_path or DB_PATH
    root = snapshots_root or SNAPSHOTS_ROOT
    reports = {}
    for snapshot_id in discover_snapshot_ids(root):
        snapshot_dir = os.path.join(root, snapshot_id)
        try:
            reports[snapshot_id] = load_snapshot(snapshot_dir, db_path, with_captures=with_captures)
        except LoadError as exc:
            reports[snapshot_id] = exc
            _record_exclusion(db_path, snapshot_id, str(exc))
    return reports
