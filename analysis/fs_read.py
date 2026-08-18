"""D16: the chat panel's other tool - reading this repo's own code and docs,
server-mediated, so the model never gets a shell.

Scoping is done by resolving symlinks and checking containment
(`Path.relative_to`), never by string-matching '..' - a traversal string
check is trivially defeated by a symlink that points outside the root
while its own path string never mentions '..'.

stdlib only: os, pathlib.
"""
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
READ_CAP = 64 * 1024  # bytes; matches T14's SSE read budget for consistency


class AccessDenied(Exception):
    pass


def _is_env_file(name):
    return name == ".env" or name.startswith(".env.")


def read_file(path, root=None):
    """Read `path` (relative to `root`, default the repo root).

    Returns (content, truncated). Raises AccessDenied - never any other
    exception - for a path that resolves outside root (including via a
    symlink) or names a .env* file anywhere under root. The caller displays
    the denial; it never surfaces a traceback to the chat.
    """
    root = pathlib.Path(root or REPO_ROOT).resolve()
    candidate = pathlib.Path(path)
    if not candidate.is_absolute():
        candidate = root / candidate

    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise AccessDenied(f"cannot read {path}: {exc}") from None

    try:
        resolved.relative_to(root)
    except ValueError:
        raise AccessDenied(f"{path} resolves outside the repo root") from None

    if not resolved.is_file():
        raise AccessDenied(f"{path} is not a regular file")

    if _is_env_file(resolved.name):
        raise AccessDenied(f"{path} is an env file and cannot be read")

    data = resolved.read_bytes()
    truncated = len(data) > READ_CAP
    content = data[:READ_CAP].decode("utf-8", errors="replace")
    return content, truncated
