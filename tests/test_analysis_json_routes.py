"""RV14: read-only JSON siblings of the four extracted payloads
(funnel/RV12, targets+runs+drilldown/RV13), plus the contract test that
guards the one failure mode that would make the whole exercise worthless -
the JSON and the HTML reporting different numbers for the same fixture and
query. Both routes call the SAME `build_payload`/`build_*_payload` function
this test drives directly too, so a figure can never diverge between them
except by a future shortcut that computes it a second time in a renderer -
exactly what this test exists to catch.

Fully offline: same committed sqlite fixtures `test_payload_contract.py` and
`test_analysis_funnel.py` already use, loaded into a real running server
(same harness `test_analysis_server.py` uses) - no network, no `claude`
subprocess.
"""
import http.client
import json
import os
import threading
from urllib.parse import urlencode

import pytest

from analysis import load, payload, server

HERE = os.path.dirname(__file__)
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")
FIXTURE_D09 = os.path.join(HERE, "fixtures", "analysis_snapshot_d09")
FIXTURE_EXTRA = os.path.join(HERE, "fixtures", "analysis_snapshot_d08_extra")
DRILL_SNAPSHOT = "analysis_snapshot_d09"


def _db_with(tmp_path, *snapshot_dirs):
    db_path = str(tmp_path / "census.sqlite")
    for snapshot_dir in snapshot_dirs:
        load.load_snapshot(snapshot_dir, db_path)
    return db_path


def _running_server(db_path):
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.getheader("Content-Type"), resp.getheader("Allow"), resp.read().decode("utf-8")
    finally:
        conn.close()


def _post(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("POST", path, body=urlencode({"x": "1"}))
        resp = conn.getresponse()
        return resp.status, resp.getheader("Allow"), resp.read()
    finally:
        conn.close()


@pytest.fixture
def running_server(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE_D09, FIXTURE_EXTRA)
    srv = _running_server(db_path)
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


# --- AC1: a JSON route returns the pane's payload as application/json -------

@pytest.mark.parametrize(
    "path,expected_keys",
    [
        ("/funnel.json", {"header", "header_figures", "dark", "takeoverable", "confidence"}),
        ("/targets.json", {"filters", "rows", "total", "filter_options"}),
        ("/runs.json", {"overlap", "runs", "per_run"}),
        (f"/drill.json?snapshot={DRILL_SNAPSHOT}", {"run", "card_data", "loaded_arms"}),
    ],
)
def test_json_route_returns_the_panes_payload_as_json(running_server, path, expected_keys):
    status, content_type, _allow, body = _get(running_server, path)
    assert status == 200
    assert content_type.startswith("application/json")
    parsed = json.loads(body)
    assert isinstance(parsed, dict)
    assert expected_keys <= set(parsed)


def test_drill_json_falls_back_to_the_latest_run_and_names_the_rejection(running_server):
    # D46: an unknown `?snapshot=` doesn't 404 or return an empty run - it
    # falls back to the latest loaded run, same as the HTML route, but the
    # JSON payload must carry the same rejection note the HTML page shows
    # rather than silently substituting a different run than the one asked
    # for.
    status, content_type, _allow, body = _get(running_server, "/drill.json?snapshot=not-a-loaded-run")
    assert status == 200
    assert content_type.startswith("application/json")
    parsed = json.loads(body)
    assert parsed["run"] is not None
    assert parsed["note"] == "'not-a-loaded-run' isn't a loaded run — showing the latest."


# --- AC3: GET/HEAD only ------------------------------------------------------

@pytest.mark.parametrize("path", ["/funnel.json", "/targets.json", "/runs.json", "/drill.json"])
def test_json_route_rejects_post_with_405_and_allow_header(running_server, path):
    status, allow, _body = _post(running_server, path)
    assert status == 405
    assert allow == "GET, HEAD"


def test_json_route_head_matches_get_headers_with_no_body(running_server):
    conn = http.client.HTTPConnection(*running_server.server_address)
    try:
        conn.request("HEAD", "/funnel.json")
        resp = conn.getresponse()
        assert resp.status == 200
        assert resp.getheader("Content-Type").startswith("application/json")
        assert resp.read() == b""
    finally:
        conn.close()


# --- AC4: still loopback-only, still one process ----------------------------

def test_cached_json_get_never_touches_the_database(running_server):
    # Same discipline `test_unchanged_get_is_served_without_touching_the_
    # database` (test_analysis_server.py) pins for the HTML routes: once a
    # JSON page is cached, a byte-identical repeat GET must not re-open a
    # connection - proven by sabotage, not timing.
    status, _ct, _allow, first = _get(running_server, "/funnel.json")
    assert status == 200

    def _explode():
        raise AssertionError("cached JSON GET must not query the database")

    running_server.get_conn = _explode
    status2, _ct, _allow, second = _get(running_server, "/funnel.json")
    assert (status2, second) == (200, first)


def test_json_routes_are_served_by_the_same_loopback_process_as_html(running_server):
    assert running_server.server_address[0] == "127.0.0.1"
    html_status, html_ct, _a, _b = _get(running_server, "/funnel")
    json_status, json_ct, _a2, _b2 = _get(running_server, "/funnel.json")
    assert (html_status, json_status) == (200, 200)
    assert html_ct.startswith("text/html")
    assert json_ct.startswith("application/json")


# --- AC2: the contract - every JSON figure equals what the HTML shows -------

def _funnel_figures(parsed):
    figures = dict(parsed["header_figures"])
    figures.update(parsed["confidence"])
    figures["dark"] = parsed["dark"]["figure"]
    figures["takeoverable"] = parsed["takeoverable"]
    figures["paas_zone"] = parsed["paas_zone_figure"]
    figures["paas_zone_by_source"] = parsed["paas_zone_by_source_figure"]
    return figures


def test_funnel_json_figures_match_the_rendered_html_for_the_same_fixture(running_server):
    _status, _ct, _allow, html_body = _get(running_server, "/funnel")
    _status2, _ct2, _allow2, json_body = _get(running_server, "/funnel.json")
    parsed = json.loads(json_body)
    plain_html = payload.plain_text(html_body)

    for name, figure in _funnel_figures(parsed).items():
        formatted_value = f"{figure['value']:,}" if isinstance(figure["value"], (int, float)) else str(figure["value"])
        assert formatted_value in html_body, f"{name}: value {formatted_value!r} not found in the rendered HTML"
        if figure["caveat"]:
            assert figure["caveat"] in plain_html, f"{name}: caveat not found verbatim in the rendered HTML"


def test_targets_json_row_total_matches_the_rendered_html(running_server):
    _status, _ct, _allow, html_body = _get(running_server, "/targets")
    _status2, _ct2, _allow2, json_body = _get(running_server, "/targets.json")
    parsed = json.loads(json_body)
    assert f"{parsed['total']:,}" in html_body
    assert len(parsed["rows"]) <= parsed["page_size"]


def test_runs_json_run_count_matches_the_rendered_html(running_server):
    _status, _ct, _allow, html_body = _get(running_server, "/runs")
    _status2, _ct2, _allow2, json_body = _get(running_server, "/runs.json")
    parsed = json.loads(json_body)
    assert f"{len(parsed['runs'])} runs" in html_body or "1 run loaded" in html_body


def test_json_and_html_read_the_same_build_payload_call(running_server, monkeypatch):
    # AC2's guard against a FUTURE shortcut (a renderer that starts computing
    # a figure a second time instead of reading `payload_`): both routes are
    # driven from the exact same `funnel.build_payload` attribute lookup, so
    # replacing it once affects whichever route is requested next - there is
    # no second, route-specific copy of the call either one could drift onto.
    import analysis.funnel as funnel_module

    calls = []
    original = funnel_module.build_payload

    def _counting(conn, watch_dir=None):
        calls.append(watch_dir)
        return original(conn, watch_dir)

    monkeypatch.setattr(funnel_module, "build_payload", _counting)
    _get(running_server, "/funnel")
    _get(running_server, "/funnel.json")
    assert len(calls) == 2
