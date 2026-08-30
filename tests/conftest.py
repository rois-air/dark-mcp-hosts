"""Whole-suite isolation from repo state.

T32: a test that never redirected DARKHOSTS_RDAP_CACHE persisted a fabricated
RDAP answer (gone.com) into the live cache the real pipeline consults. The
fix is two-layered so a *future* writable path can't repeat this by omission:

  1. every DARKHOSTS_* path env var is redirected into tmp_path for every
     test, unconditionally - a newly introduced path is isolated by default,
     not by whoever remembers to add a monkeypatch line.
  2. a session-wide guard fails the run if anything under the repo's data/
     directory changes at all, so a gap in (1) is caught immediately instead
     of silently landing in production state again.
"""
import os
import pathlib
import shutil

import pytest

from analysis import load

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"

# Every DARKHOSTS_* env var that names a filesystem path. DARKHOSTS_CONTACT
# (an email) and DARKHOSTS_DNS_NAMESERVERS (a resolver list) are not paths
# and are deliberately excluded.
_PATH_ENV_VARS = [
    "DARKHOSTS_RUN_DIR",
    "DARKHOSTS_SNAPSHOT_DIR",
    "DARKHOSTS_WATCH_DIR",
    "DARKHOSTS_RDAP_CACHE",
]


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "timing: asserts a wall-clock budget, so it measures the machine as much "
        "as the code and goes flaky under CPU contention. Run it serially - "
        "`-m 'not timing'` under any parallel runner, then the timing tests alone.",
    )


@pytest.fixture(autouse=True)
def _isolate_darkhosts_paths(monkeypatch, tmp_path):
    for name in _PATH_ENV_VARS:
        monkeypatch.setenv(name, str(tmp_path / name.lower()))


def snapshot_dir(root):
    """relpath -> (size, mtime_ns) for every file under root. {} if root is
    missing. Pure and side-effect-free, so it's directly unit-testable
    without needing a real pytest run to write into.
    """
    manifest = {}
    root = pathlib.Path(root)
    if not root.is_dir():
        return manifest
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            p = pathlib.Path(dirpath, name)
            st = p.stat()
            manifest[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return manifest


def manifest_diff(before, after):
    """None if identical, else a human-readable description of what changed."""
    if after == before:
        return None
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(p for p in (set(before) & set(after)) if before[p] != after[p])
    return f"added={added} removed={removed} changed={changed}"


@pytest.fixture(scope="session", autouse=True)
def _repo_data_dir_is_never_touched_by_tests():
    before = snapshot_dir(DATA_DIR)
    yield
    diff = manifest_diff(before, snapshot_dir(DATA_DIR))
    if diff:
        raise AssertionError(f"a test wrote into the repo's data/ directory - {diff}")


@pytest.fixture(scope="session")
def _snapshot_db_cache(tmp_path_factory):
    cache = tmp_path_factory.mktemp("snapshot_dbs")
    built = {}

    def build(snapshot_dirs):
        path = built.get(snapshot_dirs)
        if path is None:
            path = str(cache / f"{len(built)}.sqlite")
            for snapshot_dir in snapshot_dirs:
                load.load_snapshot(snapshot_dir, path)
            built[snapshot_dirs] = path
        return path

    return build


@pytest.fixture
def snapshot_db(_snapshot_db_cache, tmp_path):
    """Path to a census.sqlite built by loading `snapshot_dirs` in order.

    load.load_snapshot costs ~0.8s a call, almost all of it sqlite DDL fsync,
    and most tests need its RESULT, not its execution. The build is memoised
    for the session; every request still gets its own byte-fresh copy (~1ms),
    so function-scope semantics are unchanged and a test may mutate its
    database freely.

    The key is the ORDERED tuple of directories, because load_snapshot
    appends and rebuilds the derived tables across ALL loaded snapshots - a
    four-snapshot database is not the same artifact as a one-snapshot one.

    ponytail: keyed on directory paths only, so a snapshot directory built
    inside a test (a tmp_path-derived one, or one mutated in place) must keep
    calling load.load_snapshot directly - content-hashing every input to
    catch those is more machinery than the handful of such sites is worth.
    with_captures=True is likewise not offered: only test_analysis_load.py
    uses it, and that module is testing the loader itself.
    """
    counter = []

    def make(*snapshot_dirs):
        counter.append(None)
        dest = str(tmp_path / f"census{len(counter)}.sqlite")
        shutil.copy(_snapshot_db_cache(snapshot_dirs), dest)
        return dest

    return make
