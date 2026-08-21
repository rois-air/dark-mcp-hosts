"""D16/D28: the chat panel's other tool - reading this repo's own code and
docs, server-mediated, so the model never gets a shell. The model chooses
the path; the model is the untrusted party, so every check here is a
security boundary, not a convenience.

Scoping is done by resolving symlinks and checking containment
(`Path.relative_to`), never by string-matching '..' - a traversal string
check is trivially defeated by a symlink that points outside the root
while its own path string never mentions '..'. Resolving symlinks is
correct and is not weakened for any path, including snapshots/ - it is a
symlink to a sibling repo's tree outside this repo's audit boundary
(D28: recorded as deliberately out of scope, see DASHBOARD.md).

Denial messages never echo a path that isn't provably inside REPO_ROOT -
never the raw caller-supplied `path` (D28: it can itself be an absolute
path outside root) and never a resolved path that lands outside root - so
a traversal, a symlink-out, or an already-outside-root absolute path can
never leak filesystem structure back to the model.

stdlib only: logging, os, pathlib, stat.
"""
import logging
import pathlib
import stat

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
READ_CAP = 64 * 1024  # bytes; matches T14's SSE read budget for consistency

# D28: directories that are refused by name, checked on the resolved path's
# first component under root - never reachable through this tool regardless
# of file type. analysis-db/ holds the census DB, data/ the Shodan seed
# export: both are exactly what CLAUDE.md says must never leave this box,
# and everything read here is spliced into a prompt handed to `claude -p`.
_DENIED_DIRS = {".git", "data", "out", "analysis-db"}

_AUDIT_LOG_PATH = REPO_ROOT / "analysis-db" / "fs_read.log"
_logger = logging.getLogger(__name__)
_logger.setLevel(logging.INFO)
if not _logger.handlers:
    try:
        _AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        _handler = logging.FileHandler(str(_AUDIT_LOG_PATH))
        _handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        _logger.addHandler(_handler)
    except OSError:
        pass  # no writable analysis-db/ yet - logging still reaches caplog/root


class AccessDenied(Exception):
    pass


def _is_env_part(part):
    return part.lower().startswith(".env")


def _deny(path, reason, resolved=None, root=None):
    """Raise AccessDenied, echoing a path fragment only when it is provably
    inside `root` (i.e. `resolved` was obtained and lies under it).
    Never echoes the caller-supplied `path` directly - it may itself be an
    absolute path outside root (D28: this was the leak - a caller passing
    an already-outside-root absolute path had it echoed back verbatim).
    """
    display = "<path outside repo root>"
    if resolved is not None and root is not None:
        try:
            display = str(resolved.relative_to(root))
        except ValueError:
            pass
    _logger.warning("deny path=%r reason=%s", display, reason)
    raise AccessDenied(f"{display}: refused ({reason})")


def read_file(path, root=None):
    """Read `path` (relative to `root`, default the repo root).

    Returns (content, truncated). Raises AccessDenied - never any other
    exception - for: a path that resolves outside root (including via a
    traversal, an absolute outside path, a symlink or a malformed/null-byte
    path); a path under a denied directory (.git, data, out, analysis-db);
    a .env* path anywhere under root, matched case-insensitively by prefix
    on every path component; a hard-linked file; a non-regular file; or
    binary content. The caller displays the denial; it never surfaces a
    traceback to the chat.
    """
    root = pathlib.Path(root or REPO_ROOT).resolve()
    candidate = pathlib.Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate

    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, ValueError):
        _deny(path, "malformed path or does not exist", root=root)

    try:
        rel_parts = resolved.relative_to(root).parts
    except ValueError:
        _deny(path, "outside repo root", resolved=resolved, root=root)

    if rel_parts and rel_parts[0] in _DENIED_DIRS:
        _deny(path, "denied directory", resolved=resolved, root=root)

    if any(_is_env_part(part) for part in rel_parts):
        _deny(path, "env file", resolved=resolved, root=root)

    st = resolved.stat()
    if not stat.S_ISREG(st.st_mode):
        _deny(path, "not a regular file", resolved=resolved, root=root)

    if st.st_nlink > 1:
        _deny(path, "hard link", resolved=resolved, root=root)

    with open(resolved, "rb") as f:
        data = f.read(READ_CAP + 1)

    if b"\x00" in data[:READ_CAP]:
        _deny(path, "binary content", resolved=resolved, root=root)

    truncated = len(data) > READ_CAP
    content = data[:READ_CAP].decode("utf-8", errors="replace")
    _logger.info("allow path=%r bytes=%d truncated=%s", path, len(data[:READ_CAP]), truncated)
    return content, truncated
