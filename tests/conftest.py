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

import pytest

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
