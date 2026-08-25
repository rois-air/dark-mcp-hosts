"""D16/D28: the chat's read-only repo file tool. Every test builds its own
tiny fake repo root under tmp_path - never touches the real repo tree -
so a rogue path can't accidentally reach outside the test sandbox.
"""
import logging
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


def test_missing_file_denial_says_refused_not_no_such_file(root):
    try:
        fs_read.read_file("analysis/does_not_exist.py", root=root)
    except fs_read.AccessDenied as exc:
        assert "No such file" not in str(exc)
        assert "refused" in str(exc)


def test_reading_analysis_classify_py_in_the_real_repo_succeeds():
    # The D16 acceptance criterion names this exact file - exercised
    # against the real repo root (no injected `root`), not a fixture.
    # `truncated in (True, False)` is tautological (a bool is always one of
    # the two); classify.py is well under READ_CAP, so the real claim is
    # that it was read whole, not clipped.
    content, truncated = fs_read.read_file("analysis/classify.py")
    assert "def " in content
    assert truncated is False


def test_hard_link_to_env_is_denied(root):
    link = root / "hard.txt"
    os.link(root / ".env", link)
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("hard.txt", root=root)


def test_hard_link_to_non_env_file_is_denied(root):
    link = root / "hard_classify.py"
    os.link(root / "analysis" / "classify.py", link)
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("hard_classify.py", root=root)


@pytest.mark.parametrize("rel_path,content", [
    (".ENV", "SECRET=upper\n"),
    (".envrc", "export TOKEN=1\n"),
    (".env.d/f.txt", "SECRET=nested\n"),
])
def test_env_variants_denied(root, rel_path, content):
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file(rel_path, root=root)


@pytest.mark.parametrize("rel_path", [
    "analysis-db/census.sqlite",
    "data/seed.json",
    "out/candidates.json",
    ".git/config",
])
def test_denied_directories_refused(root, rel_path):
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("irrelevant\n")
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file(rel_path, root=root)


def test_null_byte_path_is_denied_not_a_traceback(root):
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file("analysis/classify.py\x00.txt", root=root)


def test_absolute_path_outside_root_is_denied(root):
    outside = root.parent / "outside_secret.txt"
    with pytest.raises(fs_read.AccessDenied):
        fs_read.read_file(str(outside), root=root)


def test_traversal_denial_message_never_leaks_a_resolved_path_outside_root(root):
    try:
        fs_read.read_file("../outside_secret.txt", root=root)
    except fs_read.AccessDenied as exc:
        assert str(root.parent) not in str(exc)


def test_absolute_outside_path_denial_message_never_leaks_it(root, caplog):
    # D28 verifier finding: an *already-absolute* outside-root path passed
    # in directly was echoed back verbatim by _deny, in both the exception
    # message and the "deny" log line - the caller-supplied `path` string
    # was never sanitised, only the resolved path was considered.
    outside = root.parent / "outside_secret.txt"
    with caplog.at_level(logging.WARNING, logger="analysis.fs_read"):
        try:
            fs_read.read_file(str(outside), root=root)
            assert False, "expected AccessDenied"
        except fs_read.AccessDenied as exc:
            assert str(outside) not in str(exc)
            assert str(root.parent) not in str(exc)
    deny_lines = [r for r in caplog.records if "deny" in r.message]
    assert len(deny_lines) == 1
    assert str(outside) not in deny_lines[0].message
    assert str(root.parent) not in deny_lines[0].message


def test_large_file_read_is_bounded_by_the_cap(root, monkeypatch):
    big = root / "big.bin"
    big.write_bytes(b"a" * (fs_read.READ_CAP + 1000))
    os.truncate(big, 1300 * 1024 * 1024)  # sparsely extend to ~1.3 GB

    read_sizes = []
    real_open = open

    def spy_open(file, mode="r", *args, **kwargs):
        fh = real_open(file, mode, *args, **kwargs)
        if "b" in mode:
            real_read = fh.read

            def read(n=-1):
                read_sizes.append(n)
                return real_read(n)

            fh.read = read
        return fh

    monkeypatch.setattr("builtins.open", spy_open)
    content, truncated = fs_read.read_file("big.bin", root=root)

    assert truncated is True
    assert read_sizes
    assert all(n <= fs_read.READ_CAP + 1 for n in read_sizes if n and n > 0)


def test_successful_read_emits_one_log_line(root, caplog):
    with caplog.at_level(logging.INFO, logger="analysis.fs_read"):
        fs_read.read_file("analysis/classify.py", root=root)
    allow_lines = [r for r in caplog.records if "allow" in r.message]
    assert len(allow_lines) == 1
    assert "analysis/classify.py" in allow_lines[0].message


def test_denial_emits_one_log_line(root, caplog):
    with caplog.at_level(logging.INFO, logger="analysis.fs_read"):
        with pytest.raises(fs_read.AccessDenied):
            fs_read.read_file(".env", root=root)
    deny_lines = [r for r in caplog.records if "deny" in r.message]
    assert len(deny_lines) == 1


# Written out, NOT derived from fs_read._DENIED_DIRS. A parametrization that
# reads the set under test can only ever confirm what the set already says -
# drop "snapshots" from the set and such a test stops generating the case
# instead of failing. The expectation is the last thing that should change.
_REAL_HOST_DIRS = ["acquire", "analysis-db", "data", "out",
                   "runs", "snapshots", "watch"]


@pytest.mark.parametrize("denied", _REAL_HOST_DIRS)
def test_every_denied_dir_is_refused_even_as_a_real_directory(root, denied):
    # D28. The file that matters here is REAL and INSIDE root: containment
    # cannot refuse it, so only the name rule can. Previously this was one
    # test asserting snapshots/ specifically, and it asserted it against the
    # real repo tree - which passed only while snapshots/ happened to be a
    # symlink into a sibling repo and resolved outside root. The dashboard
    # now lives in that sibling repo, snapshots/ is an ordinary directory,
    # and the old test failed. The decision was never wrong; it was resting
    # on a fact about someone's disk instead of on a line of code.
    d = root / denied
    d.mkdir()
    (d / "MANIFEST.json").write_text('{"host": "real.example"}\n')

    with pytest.raises(fs_read.AccessDenied) as exc:
        fs_read.read_file(f"{denied}/MANIFEST.json", root=root)
    assert "denied directory" in str(exc.value)


def test_the_denied_set_covers_every_gitignored_real_host_dir():
    # The set is not arbitrary: it is the gitignored directories that hold
    # real host identifiers. If a new one is added to .gitignore for that
    # reason and not here, the chat panel can read it into a `claude -p`
    # prompt. Named explicitly rather than parsed out of .gitignore, which
    # also carries patterns (*.jsonl, .env) that are not directories.
    assert fs_read._DENIED_DIRS == {".git", *_REAL_HOST_DIRS}


def test_no_network_at_import(monkeypatch):
    import importlib
    import socket

    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    import analysis.fs_read
    importlib.reload(analysis.fs_read)
