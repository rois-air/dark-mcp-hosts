import importlib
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
