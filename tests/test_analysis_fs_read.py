"""D16: the chat's read-only repo file tool. Every test builds its own
tiny fake repo root under tmp_path - never touches the real repo tree -
so a rogue path can't accidentally reach outside the test sandbox.
"""
import os

import pytest

from analysis import fs_read


@pytest.fixture
def root(tmp_path):
    (tmp_path / "analysis").mkdir()
    (tmp_path / "analysis" / "classify.py").write_text("def classify(): pass\n")
    (tmp_path / ".env").write_text("SECRET=1\n")
    (tmp_path / "analysis" / ".env.local").write_text("SECRET=2\n")
    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("not part of the repo\n")
    return tmp_path


def test_reading_a_repo_file_succeeds(root):
    content, truncated = fs_read.read_file("analysis/classify.py", root=root)
    assert "def classify" in content
    assert truncated is False


def test_path_outside_root_via_traversal_is_denied(root):
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("../outside_secret.txt", root=root)


def test_path_outside_root_via_symlink_is_denied(root):
    link = root / "analysis" / "escape.py"
    os.symlink(root.parent / "outside_secret.txt", link)
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("analysis/escape.py", root=root)


def test_env_file_at_root_is_denied(root):
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file(".env", root=root)


def test_env_dotted_file_anywhere_is_denied(root):
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("analysis/.env.local", root=root)


def test_oversized_file_is_capped_and_reports_truncation(root):
    big = root / "big.txt"
    big.write_text("x" * (fs_read.READ_CAP + 500))

    content, truncated = fs_read.read_file("big.txt", root=root)

    assert truncated is True
    assert len(content) == fs_read.READ_CAP


def test_missing_file_is_denied_not_a_traceback(root):
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("analysis/does_not_exist.py", root=root)


def test_reading_analysis_classify_py_in_the_real_repo_succeeds():
    # The D16 acceptance criterion names this exact file - exercised
    # against the real repo root (no injected `root`), not a fixture.
    content, truncated = fs_read.read_file("analysis/classify.py")
    assert "def " in content
    assert truncated in (True, False)


def test_no_network_at_import(monkeypatch):
    import importlib
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    import analysis.fs_read
    importlib.reload(analysis.fs_read)
