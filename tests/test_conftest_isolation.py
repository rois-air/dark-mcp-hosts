"""T32: DARKHOSTS_* path env vars are redirected for every test by default,
and the data/-directory guard's diffing logic is correct, independent of a
real pytest sub-run writing into the repo (which the suite itself must never
do).
"""
import os

from darkhosts.rdap_cache import RdapCache
from tests.conftest import _PATH_ENV_VARS, manifest_diff, snapshot_dir


def test_every_path_env_var_is_redirected_into_tmp_path(tmp_path):
    for name in _PATH_ENV_VARS:
        assert os.environ[name].startswith(str(tmp_path)), name


def test_rdap_cache_default_path_resolves_inside_tmp_path_not_the_repo():
    cache = RdapCache()
    assert "dark-mcp-hosts/data" not in cache.path
    assert os.environ["DARKHOSTS_RDAP_CACHE"] in cache.path or \
        cache.path == os.environ["DARKHOSTS_RDAP_CACHE"]


def test_manifest_diff_is_none_when_unchanged():
    snap = {"a.json": (10, 123)}
    assert manifest_diff(snap, dict(snap)) is None


def test_manifest_diff_reports_a_deliberate_write(tmp_path):
    before = snapshot_dir(tmp_path)
    (tmp_path / "sneaky.json").write_text("{}")
    after = snapshot_dir(tmp_path)
    diff = manifest_diff(before, after)
    assert diff is not None
    assert "sneaky.json" in diff


def test_manifest_diff_reports_a_modification():
    before = {"c.json": (10, 100)}
    after = {"c.json": (10, 200)}
    diff = manifest_diff(before, after)
    assert diff is not None
    assert "c.json" in diff


def test_snapshot_dir_of_missing_root_is_empty(tmp_path):
    assert snapshot_dir(tmp_path / "does-not-exist") == {}
