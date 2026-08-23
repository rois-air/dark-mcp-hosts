"""D110: POST to a GET-only route replied 405 with a literal `Allow: GET`,
denying the HEAD that D80 implemented on every route. And PUT, DELETE,
PATCH, OPTIONS, TRACE and any verb nobody registered fell through to
http.server's own bare `501 Unsupported method`, with no Allow header at
all.

Verified over real HTTP against a live in-process server: for every route
and every method in the unsupported set, the reply must be 405 with an
Allow header equal to exactly the methods that actually return non-405 on
that route - a hardcoded "GET" (missing HEAD) or a missing header (PUT,
OPTIONS, ...) both fail this.
"""
import http.client
import os
import threading

import pytest

from analysis import load, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_ROUTES = ["/", "/funnel", "/targets", "/runs", "/drill"]
_UNSUPPORTED_METHODS = ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "FROBNICATE"]
_BODY_METHODS = {"POST", "PUT", "PATCH"}


def _running_server(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _request(srv, method, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        body = "" if method in _BODY_METHODS else None
        conn.request(method, path, body=body)
        resp = conn.getresponse()
        resp.read()
        return resp.status, resp.getheader("Allow")
    finally:
        conn.close()


@pytest.fixture
def srv(tmp_path):
    s = _running_server(tmp_path)
    yield s
    s.shutdown()
    s.server_close()


@pytest.mark.parametrize("route", _ROUTES)
def test_every_unsupported_method_gets_405_with_the_routes_real_allow_set(srv, route):
    expected_allowed = {"GET", "HEAD", "POST"} if route == "/drill" else {"GET", "HEAD"}

    # the methods this route really serves must NOT be denied.
    for method in expected_allowed:
        status, _ = _request(srv, method, route)
        assert status != 405, f"{method} {route} unexpectedly denied"

    # everything else must be 405 with an Allow header matching that set
    # exactly - proves a hardcoded "GET" (missing HEAD) fails, and proves
    # the generic verb (FROBNICATE) is no longer a bare 501.
    for method in _UNSUPPORTED_METHODS:
        if method in expected_allowed:
            continue
        status, allow = _request(srv, method, route)
        assert status == 405, f"{method} {route} expected 405, got {status}"
        assert allow is not None, f"{method} {route}: missing Allow header"
        assert {part.strip() for part in allow.split(",")} == expected_allowed, (
            f"{method} {route}: Allow={allow!r} does not match the route's real support {expected_allowed!r}"
        )


def test_unknown_route_stays_404_not_405_for_every_method(srv):
    for method in ["GET", "HEAD"] + _UNSUPPORTED_METHODS:
        status, allow = _request(srv, method, "/nope")
        assert status == 404, f"{method} /nope expected 404, got {status}"
        assert allow is None
