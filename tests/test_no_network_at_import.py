"""R25: the guard used to patch socket.socket/create_connection in-process and
importlib.reload() the already-imported modules. reload() only re-executes the
named module's own top-level code - it does not touch sys.modules entries the
module merely references - so if an earlier-sorting test file had already
imported analysis.review (warming socket/ssl fully before this file's
monkeypatch ever ran), a network-capable import added later would sail through
the reload-based check on a full-suite run and fail only when this file was
run alone (exactly what happened to R16's regression). Running the check in a
brand-new subprocess interpreter every time removes the dependency on
collection order entirely: nothing this process has already imported can be
inherited by a child interpreter that starts empty.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_BLOCK_SOCKET = textwrap.dedent("""
    import socket

    # A plain function replacement for socket.socket breaks unrelated
    # stdlib imports that subclass it (ssl.py: "class SSLSocket(socket):"),
    # since class-statement subclassing needs a class, not a callable - it
    # would raise TypeError on the FIRST fresh `import ssl`, not on an
    # actual network call, and mask the very thing this guard checks for.
    # Overriding __new__ on a real subclass keeps subclassing legal while
    # still blocking before any socket() syscall happens.
    class _BlockedSocket(socket.socket):
        def __new__(cls, *args, **kwargs):
            raise AssertionError("network call attempted at import time")

    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    socket.socket = _BlockedSocket
    socket.create_connection = _blocked
""")

_DARKHOSTS_GUARD = _BLOCK_SOCKET + textwrap.dedent("""
    import darkhosts
    import darkhosts.config
    import darkhosts.util_net
    import darkhosts.util_io
    import darkhosts.stages
""")

_ANALYSIS_GUARD = _BLOCK_SOCKET + textwrap.dedent("""
    import pkgutil

    import analysis

    module_names = [
        info.name for info in pkgutil.walk_packages(analysis.__path__, prefix="analysis.")
    ]
    required = {"analysis.classify", "analysis.targets", "analysis.diff",
                "analysis.retractions", "analysis.funnel", "analysis.runs"}
    missing = required - set(module_names)
    assert not missing, f"walk_packages missed {sorted(missing)}"
    for name in module_names:
        __import__(name)
""")


def _run_guard(script, pythonpath_prefix=None):
    env = dict(os.environ)
    parts = [pythonpath_prefix] if pythonpath_prefix else []
    parts.append(REPO_ROOT)
    if env.get("PYTHONPATH"):
        parts.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(parts)
    # `python -c` always inserts the *current working directory* as
    # sys.path[0], ahead of PYTHONPATH - so cwd=REPO_ROOT would let the real
    # analysis/darkhosts win over a shadowed PYTHONPATH entry regardless of
    # ordering. Run from an empty, unrelated directory so PYTHONPATH order
    # is the only thing that decides which package gets imported.
    with tempfile.TemporaryDirectory() as neutral_cwd:
        return subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True, text=True, cwd=neutral_cwd, env=env,
        )


def test_import_makes_no_network_call():
    result = _run_guard(_DARKHOSTS_GUARD)
    assert result.returncode == 0, result.stderr


def test_analysis_layer_import_makes_no_network_call():
    """D34: this guard used to name five darkhosts modules and no analysis
    module at all, so analysis/ - the entire second package, including six
    modules (classify, targets, diff, retractions, funnel, runs) with no
    import guard anywhere - could import httpx or open a socket at module
    scope and no test would notice. `pkgutil.walk_packages` enumerates
    every submodule of analysis/ rather than naming them by hand, so a
    module added later is covered without editing this test."""
    result = _run_guard(_ANALYSIS_GUARD)
    assert result.returncode == 0, result.stderr


def test_guard_is_immune_to_an_already_warm_module_table():
    """R25 AC2: warm socket/ssl and both packages in THIS process first -
    standing in for an earlier-sorting test file that imported them before
    this file's checks ran - then confirm the subprocess guard's verdict is
    unchanged. A reload()-based guard would have nothing left to catch here;
    a fresh-interpreter guard does not care what this process already did."""
    import analysis
    import analysis.review
    import darkhosts
    import darkhosts.util_net

    assert _run_guard(_DARKHOSTS_GUARD).returncode == 0
    assert _run_guard(_ANALYSIS_GUARD).returncode == 0


def test_guard_fails_when_the_analysis_package_gains_a_network_capable_import(tmp_path):
    """R25 AC1: prove the guard can actually fail. A shadow copy of analysis/
    gets one extra module that opens a socket at import time; walk_packages
    picks it up like it would any real module, so the guard must catch it -
    and this test runs as part of the full suite, so a guard that only
    reported success here would fail this assertion, not pass vacuously."""
    shadow_root = tmp_path / "shadow"
    shutil.copytree(
        os.path.join(REPO_ROOT, "analysis"), str(shadow_root / "analysis"),
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    (shadow_root / "analysis" / "_evil.py").write_text(
        "import socket\nsocket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
    )

    result = _run_guard(_ANALYSIS_GUARD, pythonpath_prefix=str(shadow_root))
    assert result.returncode != 0
    assert "network call attempted at import time" in result.stderr
