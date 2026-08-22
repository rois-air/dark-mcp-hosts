import ast
import json
import os
import shutil
import socket
import sqlite3
import stat
import sys

import pytest

from analysis import load

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_DIR_2 = os.path.join(HERE, "fixtures", "analysis_snapshot_2")
CORRUPT_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot_corrupt_sha")
MANIFESTS_DIR = os.path.join(HERE, "fixtures", "analysis_manifests")


def _manifest(name):
    with open(os.path.join(MANIFESTS_DIR, name)) as f:
        return json.load(f)


def _copy_mutable(src, dst):
    shutil.copytree(src, dst)
    return dst


def _chmod_readonly(directory):
    for root, dirs, files in os.walk(directory):
        for name in files:
            os.chmod(os.path.join(root, name), stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    os.chmod(directory, stat.S_IRUSR | stat.S_IXUSR | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def _chmod_writable(directory):
    os.chmod(directory, stat.S_IRWXU)
    for root, dirs, files in os.walk(directory):
        for name in dirs:
            os.chmod(os.path.join(root, name), stat.S_IRWXU)
        for name in files:
            os.chmod(os.path.join(root, name), stat.S_IRUSR | stat.S_IWUSR)


def test_load_writes_db_with_expected_tables_and_touches_nothing_in_snapshot_dir(tmp_path):
    before = sorted(os.listdir(FIXTURE_DIR))
    _chmod_readonly(FIXTURE_DIR)
    try:
        db_path = tmp_path / "census.sqlite"
        report = load.load_snapshot(FIXTURE_DIR, str(db_path))
    finally:
        _chmod_writable(FIXTURE_DIR)

    assert sorted(os.listdir(FIXTURE_DIR)) == before
    assert not report.notes

    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("SELECT count(*) FROM seed").fetchone()[0] == 12
        assert conn.execute("SELECT count(*) FROM state").fetchone()[0] == 12
        assert conn.execute("SELECT count(*) FROM verdicts").fetchone()[0] == 3
        assert conn.execute("SELECT count(*) FROM captures").fetchone()[0] == 5
        arms = {row[0] for row in conn.execute("SELECT DISTINCT arm FROM seed")}
        assert arms == {"censys+shodan"}
        snapshots = {row[0] for row in conn.execute("SELECT DISTINCT snapshot FROM seed")}
        assert snapshots == {"analysis_snapshot"}
        row = conn.execute(
            "SELECT verdict_takeoverable, verdict_method FROM verdicts WHERE target_id = ?",
            ("dark1.example:443",),
        ).fetchone()
        assert row == (1, "RDAP_UNREGISTERED")
        statuses = {
            row[0] for row in conn.execute(
                "SELECT status FROM provenance WHERE kind = 'checksum'"
            )
        }
        assert statuses == {"verified"}
        source_counts = dict(
            conn.execute(
                "SELECT key, value FROM provenance WHERE kind = 'source_count'"
            ).fetchall()
        )
        assert source_counts == {"shodan": "8", "censys": "4"}
        # WAL mode - the server must be able to read while a load writes.
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        # by default, only body_sha256/body_len - never the real body text.
        body_snippets = {row[0] for row in conn.execute("SELECT body_snippet FROM captures")}
        assert body_snippets == {None}
    finally:
        conn.close()


# --- D44: the covering index for diff.py's bounded path lookup --------------

def test_covering_index_for_diff_path_query_exists_and_needs_no_table_fetch(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    conn = sqlite3.connect(db_path)
    try:
        names = {
            row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='captures'"
            )
        }
        assert "idx_captures_snapshot_layer_target_path" in names
        plan = conn.execute(
            "EXPLAIN QUERY PLAN SELECT DISTINCT target_id, path FROM captures "
            "WHERE snapshot = ? AND layer_reached = 'http' AND target_id IN (?, ?) "
            "AND path IS NOT NULL",
            ("analysis_snapshot", "dark1.example:443", "dark2.example:443"),
        ).fetchall()
        detail = " ".join(row[-1] for row in plan)
        assert "COVERING INDEX idx_captures_snapshot_layer_target_path" in detail
    finally:
        conn.close()


def test_with_captures_populates_body_snippet_and_default_load_does_not(tmp_path):
    with_path = str(tmp_path / "with_captures.sqlite")
    load.load_snapshot(FIXTURE_DIR, with_path, with_captures=True)
    conn = sqlite3.connect(with_path)
    try:
        row = conn.execute(
            "SELECT body_snippet, body_len FROM captures WHERE target_id = ?",
            ("vhosta.example:443",),
        ).fetchone()
        assert row[0] == '{"jsonrpc":"2.0","result":{}}'
        assert row[1] == len('{"jsonrpc":"2.0","result":{}}')
    finally:
        conn.close()


def test_loading_two_snapshots_keeps_both_and_reload_leaves_the_other_byte_identical(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    load.load_snapshot(FIXTURE_DIR_2, db_path)

    conn = sqlite3.connect(db_path)
    try:
        snapshots = {row[0] for row in conn.execute("SELECT DISTINCT snapshot FROM seed")}
        assert snapshots == {"analysis_snapshot", "analysis_snapshot_2"}
        arms = dict(conn.execute("SELECT DISTINCT snapshot, arm FROM seed").fetchall())
        assert arms == {"analysis_snapshot": "censys+shodan", "analysis_snapshot_2": "registry"}
        before = conn.execute(
            "SELECT * FROM seed WHERE snapshot = ? ORDER BY target_id", ("analysis_snapshot_2",)
        ).fetchall()
    finally:
        conn.close()

    # Reloading snapshot 1 must not disturb snapshot 2's rows.
    load.load_snapshot(FIXTURE_DIR, db_path)

    conn = sqlite3.connect(db_path)
    try:
        after = conn.execute(
            "SELECT * FROM seed WHERE snapshot = ? ORDER BY target_id", ("analysis_snapshot_2",)
        ).fetchall()
        assert after == before
        assert conn.execute("SELECT count(*) FROM seed WHERE snapshot = ?", ("analysis_snapshot",)).fetchone()[0] == 12
        assert conn.execute("SELECT count(*) FROM seed").fetchone()[0] == 15
    finally:
        conn.close()


def test_a_crash_during_materialisation_leaves_no_table_inconsistent(tmp_path, monkeypatch):
    """D18 acceptance: 'a load that raises partway leaves no materialised
    table inconsistent with the base tables.' Base-table inserts and the
    inventory/derived rebuild share one transaction (load_snapshot's own
    BEGIN/commit/rollback) - a failure inside the rebuild step must roll
    back the inserts too, so the materialised tables staying exactly as
    they were is consistency, not luck."""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    load.load_snapshot(FIXTURE_DIR_2, db_path)

    def _table_snapshot(conn):
        tables = ("seed", "state", "verdicts", "captures", "inventory", "inventory_derived")
        return {t: conn.execute(f"SELECT * FROM {t} ORDER BY 1, 2").fetchall() for t in tables}

    conn = sqlite3.connect(db_path)
    try:
        before = _table_snapshot(conn)
    finally:
        conn.close()

    def _boom(conn):
        raise RuntimeError("simulated crash mid-materialisation")

    monkeypatch.setattr(load.derive, "ensure_view", _boom)
    with pytest.raises(RuntimeError, match="simulated crash"):
        load.load_snapshot(FIXTURE_DIR, db_path)  # reload - inserts would run, then the crash

    conn = sqlite3.connect(db_path)
    try:
        after = _table_snapshot(conn)
    finally:
        conn.close()

    assert after == before


def test_load_snapshot_alone_populates_the_materialised_tables_with_no_separate_command(tmp_path):
    """D18 acceptance: 'the rebuild is invoked by load itself, asserted by
    loading a fixture snapshot and finding the materialised table populated
    with no separate command run.' Call ONLY load.load_snapshot - no
    inventory.ensure_views / derive.ensure_view of our own - then query
    `inventory` and `inventory_derived` directly."""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)

    conn = sqlite3.connect(db_path)
    try:
        kind = dict(conn.execute(
            "SELECT name, type FROM sqlite_master WHERE name IN "
            "('inventory', 'inventory_derived')"
        ).fetchall())
        assert kind["inventory"] == "table"
        assert kind["inventory_derived"] == "table"
        assert conn.execute("SELECT count(*) FROM inventory").fetchone()[0] > 0
        assert conn.execute("SELECT count(*) FROM inventory_derived").fetchone()[0] > 0
    finally:
        conn.close()


def test_sha256_mismatch_fails_loudly_and_writes_no_db(tmp_path):
    db_path = tmp_path / "x.sqlite"
    with pytest.raises(load.LoadError) as exc:
        load.load_snapshot(CORRUPT_DIR, str(db_path))
    assert "01_seed.json" in str(exc.value)
    assert not db_path.exists()


def test_sha256_mismatch_on_second_load_leaves_existing_db_unmodified(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    conn = sqlite3.connect(db_path)
    before = conn.execute("SELECT * FROM seed ORDER BY target_id").fetchall()
    conn.close()

    with pytest.raises(load.LoadError):
        load.load_snapshot(CORRUPT_DIR, db_path)

    conn = sqlite3.connect(db_path)
    try:
        after = conn.execute("SELECT * FROM seed ORDER BY target_id").fetchall()
        assert after == before
    finally:
        conn.close()


def test_missing_sha256sums_records_not_verifiable_and_load_proceeds(tmp_path):
    snap = _copy_mutable(FIXTURE_DIR, str(tmp_path / "snap"))
    os.remove(os.path.join(snap, "SHA256SUMS"))

    db_path = tmp_path / "out.sqlite"
    report = load.load_snapshot(snap, str(db_path))

    checksum_rows = [row for row in report.provenance if row[0] == "checksum"]
    assert checksum_rows and all(row[3] == "not_verifiable" for row in checksum_rows)
    conn = sqlite3.connect(str(db_path))
    try:
        statuses = {
            row[0] for row in conn.execute(
                "SELECT status FROM provenance WHERE kind = 'checksum'"
            )
        }
        assert statuses == {"not_verifiable"}
    finally:
        conn.close()


def test_missing_required_key_is_an_error_naming_the_key(tmp_path):
    snap = _copy_mutable(FIXTURE_DIR, str(tmp_path / "snap"))
    os.remove(os.path.join(snap, "SHA256SUMS"))

    state_path = os.path.join(snap, "03_state.json")
    with open(state_path) as f:
        rows = json.load(f)
    del rows[0]["framework"]
    with open(state_path, "w") as f:
        json.dump(rows, f)

    db_path = tmp_path / "out.sqlite"
    with pytest.raises(load.LoadError) as exc:
        load.load_snapshot(snap, str(db_path))
    assert "framework" in str(exc.value)
    assert not db_path.exists()


def test_unknown_key_is_a_note_not_an_abort(tmp_path):
    snap = _copy_mutable(FIXTURE_DIR, str(tmp_path / "snap"))
    os.remove(os.path.join(snap, "SHA256SUMS"))

    seed_path = os.path.join(snap, "01_seed.json")
    with open(seed_path) as f:
        rows = json.load(f)
    rows[0]["reached_via_redirect_from"] = "other.example"
    with open(seed_path, "w") as f:
        json.dump(rows, f)

    db_path = tmp_path / "out.sqlite"
    report = load.load_snapshot(snap, str(db_path))

    assert any("reached_via_redirect_from" in note and "01_seed.json" in note
                for note in report.notes)
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("SELECT count(*) FROM seed").fetchone()[0] == 12
    finally:
        conn.close()


def test_derive_arm_from_manifest_seed_sources_and_legacy_source():
    # Sorted, de-duplicated family labels, not a raw join.
    assert load._derive_arm({"seed": {"sources": ["shodan", "censys"]}}, "d") == "censys+shodan"
    assert load._derive_arm({"seed": {"sources": ["censys_web"]}}, "d") == "censys_web"
    with pytest.raises(load.LoadError):
        load._derive_arm({}, "d")
    with pytest.raises(load.LoadError):
        load._derive_arm({"seed": {}}, "d")


def test_legacy_bare_source_string_populates_arm_not_null():
    manifest = _manifest("legacy_source_string.json")
    assert load._derive_arm(manifest, "d") == "shodan"


def test_registry_eight_sources_collapse_to_one_normalised_label():
    manifest = _manifest("registry_eight_sources.json")
    assert load._derive_arm(manifest, "d") == "registry"
    rows = load._source_count_rows(manifest)
    assert len(rows) == 8
    assert ("source_count", "registry:official", "15", None) in rows


def test_censys_web_and_censys_stay_distinct_arms():
    assert load._derive_arm({"seed": {"sources": ["censys_web"]}}, "d") == "censys_web"
    assert load._derive_arm({"seed": {"sources": ["censys"]}}, "d") == "censys"
    manifest = {"seed": {"sources": ["censys", "censys_web"]}}
    arm = load._derive_arm(manifest, "d")
    assert "censys" in arm.split("+") and "censys_web" in arm.split("+")


def test_discover_snapshot_ids_lists_directories_never_hardcoded(tmp_path):
    (tmp_path / "2026-08-13-shodan-censys-18085").mkdir()
    (tmp_path / "2026-08-16-censys-web-27228").mkdir()
    (tmp_path / "SHA256SUMS").write_text("not a snapshot dir")
    (tmp_path / ".hidden").mkdir()
    assert load.discover_snapshot_ids(str(tmp_path)) == [
        "2026-08-13-shodan-censys-18085", "2026-08-16-censys-web-27228",
    ]


def test_discover_snapshot_ids_on_missing_root_is_empty():
    assert load.discover_snapshot_ids("/nonexistent/path/for/sure") == []


def test_load_all_loads_every_discovered_snapshot(tmp_path):
    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(FIXTURE_DIR_2, root / "analysis_snapshot_2")

    db_path = tmp_path / "census.sqlite"
    reports = load.load_all(db_path=str(db_path), snapshots_root=str(root))

    assert set(reports) == {"analysis_snapshot", "analysis_snapshot_2"}
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("SELECT count(*) FROM seed").fetchone()[0] == 15
    finally:
        conn.close()


NO_REDIRECT_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot_no_redirect")


def test_loading_the_no_redirect_snapshot_by_id_still_raises(tmp_path):
    db_path = tmp_path / "out.sqlite"
    with pytest.raises(load.LoadError) as exc:
        load.load_snapshot(NO_REDIRECT_DIR, str(db_path))
    assert "final_host" in str(exc.value)
    assert "final_path" in str(exc.value)


def test_load_all_skips_an_unloadable_snapshot_but_loads_the_rest(tmp_path):
    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(NO_REDIRECT_DIR, root / "analysis_snapshot_no_redirect")

    db_path = tmp_path / "census.sqlite"
    reports = load.load_all(db_path=str(db_path), snapshots_root=str(root))

    assert set(reports) == {"analysis_snapshot", "analysis_snapshot_no_redirect"}
    assert isinstance(reports["analysis_snapshot_no_redirect"], load.LoadError)
    assert "final_host" in str(reports["analysis_snapshot_no_redirect"])
    assert not isinstance(reports["analysis_snapshot"], load.LoadError)

    conn = sqlite3.connect(str(db_path))
    try:
        # The loadable snapshot's own rows are there...
        assert conn.execute(
            "SELECT count(*) FROM seed WHERE snapshot='analysis_snapshot'"
        ).fetchone()[0] == 12
        # ...and the unloadable one contributed nothing - no synthesised
        # final_host/final_path, no partial row of any kind.
        assert conn.execute(
            "SELECT count(*) FROM seed WHERE snapshot='analysis_snapshot_no_redirect'"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT count(*) FROM captures WHERE snapshot='analysis_snapshot_no_redirect'"
        ).fetchone()[0] == 0
    finally:
        conn.close()


def test_load_all_records_the_exclusion_reason_in_the_database(tmp_path):
    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(NO_REDIRECT_DIR, root / "analysis_snapshot_no_redirect")

    db_path = tmp_path / "census.sqlite"
    load.load_all(db_path=str(db_path), snapshots_root=str(root))

    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute(
            "SELECT reason FROM load_exclusions WHERE snapshot='analysis_snapshot_no_redirect'"
        ).fetchone()
    finally:
        conn.close()
    assert row is not None
    assert "final_host" in row[0] and "final_path" in row[0]


def test_a_snapshot_that_later_loads_cleanly_clears_its_old_exclusion(tmp_path):
    db_path = tmp_path / "census.sqlite"
    load._record_exclusion(str(db_path), "analysis_snapshot", "a stale, fixed reason")

    load.load_snapshot(FIXTURE_DIR, str(db_path))

    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute(
            "SELECT * FROM load_exclusions WHERE snapshot='analysis_snapshot'"
        ).fetchone()
    finally:
        conn.close()
    assert row is None


def test_cli_whole_census_load_exits_nonzero_but_still_loads_the_rest(tmp_path, monkeypatch, capsys):
    from analysis import __main__ as cli

    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(NO_REDIRECT_DIR, root / "analysis_snapshot_no_redirect")
    db_path = tmp_path / "census.sqlite"

    monkeypatch.setattr(load, "SNAPSHOTS_ROOT", str(root))
    monkeypatch.setattr(load, "DB_PATH", str(db_path))

    with pytest.raises(SystemExit) as exc:
        cli.main(["load"])
    assert exc.value.code != 0

    err = capsys.readouterr().err
    assert "analysis_snapshot_no_redirect" in err
    assert "final_host" in err and "final_path" in err

    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute(
            "SELECT count(*) FROM seed WHERE snapshot='analysis_snapshot'"
        ).fetchone()[0] == 12
    finally:
        conn.close()


def test_cli_load_by_id_of_the_no_redirect_snapshot_still_raises(tmp_path, monkeypatch):
    from analysis import __main__ as cli

    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(NO_REDIRECT_DIR, root / "analysis_snapshot_no_redirect")
    db_path = tmp_path / "census.sqlite"

    monkeypatch.setattr(load, "SNAPSHOTS_ROOT", str(root))
    monkeypatch.setattr(load, "DB_PATH", str(db_path))

    with pytest.raises(load.LoadError):
        cli.main(["load", "analysis_snapshot_no_redirect"])


def test_gitignore_covers_analysis_db_snapshots_and_sqlite():
    with open(os.path.join(HERE, "..", ".gitignore")) as f:
        lines = {line.strip() for line in f}
    assert "analysis-db/" in lines
    assert "*.sqlite" in lines
    assert "snapshots" in lines


def test_git_check_ignore_passes_for_db_dir_sqlite_file_and_snapshots_symlink():
    import subprocess
    repo_root = os.path.join(HERE, "..")
    result = subprocess.run(
        ["git", "check-ignore", "analysis-db/", "analysis-db/census.sqlite", "snapshots"],
        cwd=repo_root, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr


def test_analysis_import_makes_no_network_call(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    import importlib
    import analysis
    import analysis.load
    import analysis.__main__

    importlib.reload(analysis)
    importlib.reload(analysis.load)
    importlib.reload(analysis.__main__)


def test_analysis_imports_nothing_beyond_stdlib_and_its_own_package():
    analysis_dir = os.path.join(HERE, "..", "analysis")
    stdlib = sys.stdlib_module_names
    for name in ("__init__.py", "load.py", "__main__.py"):
        path = os.path.join(analysis_dir, name)
        with open(path) as f:
            tree = ast.parse(f.read(), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in stdlib, f"{name} imports non-stdlib module {alias.name!r}"
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    continue  # relative import within analysis/
                top = (node.module or "").split(".")[0]
                assert top in stdlib, f"{name} imports non-stdlib module {node.module!r}"


def test_hosting_and_censys_seed_scripts_are_deleted():
    analysis_dir = os.path.join(HERE, "..", "analysis")
    assert not os.path.exists(os.path.join(analysis_dir, "hosting.py"))
    assert not os.path.exists(os.path.join(analysis_dir, "censys_seed.py"))


def test_no_analysis_source_file_opens_a_path_outside_the_repo():
    # hosting.py's defect was exactly this: a literal open() of a path under
    # /data/dev/air/experiments/paas-cert-shape/data/final.json - a real,
    # multi-segment filesystem path. Every string literal in every
    # analysis/*.py must not look like one of those. server.py's single-
    # segment HTTP route literals ("/", "/funnel", ...) have a different
    # shape - at most one "/" - and are not filesystem paths, so they are
    # not what this guard is for.
    analysis_dir = os.path.join(HERE, "..", "analysis")
    repo_root = os.path.abspath(os.path.join(analysis_dir, ".."))
    for name in os.listdir(analysis_dir):
        if not name.endswith(".py"):
            continue
        path = os.path.join(analysis_dir, name)
        with open(path) as f:
            tree = ast.parse(f.read(), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                looks_like_fs_path = node.value.startswith("/") and node.value.count("/") >= 2
                assert not (looks_like_fs_path and not node.value.startswith(repo_root)), (
                    f"{name} contains an absolute path literal outside the repo: {node.value!r}"
                )
