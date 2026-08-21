import importlib
import pkgutil
import socket

import pytest


def test_import_makes_no_network_call(monkeypatch):
    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    import darkhosts
    import darkhosts.config
    import darkhosts.util_net
    import darkhosts.util_io
    import darkhosts.stages

    importlib.reload(darkhosts)
    importlib.reload(darkhosts.config)
    importlib.reload(darkhosts.util_net)
    importlib.reload(darkhosts.util_io)
    importlib.reload(darkhosts.stages)


def test_analysis_layer_import_makes_no_network_call(monkeypatch):
    """D34: this guard used to name five darkhosts modules and no analysis
    module at all, so analysis/ - the entire second package, including six
    modules (classify, targets, diff, retractions, funnel, runs) with no
    import guard anywhere - could import httpx or open a socket at module
    scope and no test would notice. `pkgutil.walk_packages` enumerates
    every submodule of analysis/ rather than naming them by hand, so a
    module added later is covered without editing this test."""
    def _blocked(*args, **kwargs):
        raise AssertionError("network call attempted at import time")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)

    import analysis

    module_names = [
        info.name for info in pkgutil.walk_packages(analysis.__path__, prefix="analysis.")
    ]
    assert {"analysis.classify", "analysis.targets", "analysis.diff",
            "analysis.retractions", "analysis.funnel", "analysis.runs"} <= set(module_names)

    importlib.reload(analysis)
    for name in module_names:
        importlib.reload(importlib.import_module(name))
