"""Shared, guarded import of MCP-Scanner's pure grading logic.

Both stage 2 (the live probe) and darkhosts.adapters (T16's Shodan fan-out,
which needs cert_names to decide "real" names) need the identical
sys.path-guarded import - one copy, not two, so a bad MCP_SCANNER_PATH fails
the same clear way from either caller.
"""
import os
import sys

from . import config

_module = None


def load():
    global _module
    if _module is not None:
        return _module

    path = config.MCP_SCANNER_PATH
    if not os.path.isdir(path):
        raise RuntimeError(
            f"MCP_SCANNER_PATH={path!r} is not a directory; set the MCP_SCANNER_PATH "
            "env var to an MCP-Scanner checkout containing mcp_scanner.py"
        )
    if path not in sys.path:
        sys.path.insert(0, path)
    try:
        import mcp_scanner
    except ImportError as exc:
        raise RuntimeError(
            f"could not import mcp_scanner from MCP_SCANNER_PATH={path!r}: {exc}"
        ) from exc

    _module = mcp_scanner
    return mcp_scanner
