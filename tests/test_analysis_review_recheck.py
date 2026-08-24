"""R10: the re-check control - one reviewer-triggered GET, one host at a
time, rate-limited, and labelled as live at the point of use.

Fully offline: every request the control could issue is intercepted by an
`httpx.MockTransport` injected through `server.make_server`, so this file
never opens a real socket. The running server itself still binds a real
127.0.0.1 port (same pattern as tests/test_analysis_review_decisions.py) -
only the OUTBOUND leg (recheck.py's own GET) is replaced.
"""
import http.client
import json
import os
import re
import tempfile
import threading
from urllib.parse import urlencode

import httpx

from darkhosts import config

from analysis import load, recheck, review, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

# Same pattern as tests/test_detection_only.py's REAL_ADDRESS_RE - kept
# local rather than imported so this file has no cross-test-module import.
_REAL_ADDRESS_RE = re.compile(
    r"\b[\w.+-]+@(?!example\.(?:com|org|net)\b)(?!\w+\.example\b)[\w.-]+\.[a-z]{2,}\b",
    re.IGNORECASE)

_TARGET = "netlify1.example:443"
_HOST = "netlify1.example"
# F20: a ".example" domain is exactly what _REAL_ADDRESS_RE excludes by
# design, so the findall()-based half of test_recheck_never_carries_or_
# renders_the_contact_address could never fire regardless of what the code
# rendered. Assembled from parts at runtime, with a domain the pattern does
# NOT exclude, so it both actually matches the guard and is never a literal
# real-shaped address committed to the tree.
_CONTACT_USER, _CONTACT_DOMAIN, _CONTACT_TLD = "reallyaperson", "realcompany", "com"
_CONTACT = f"{_CONTACT_USER}@{_CONTACT_DOMAIN}.{_CONTACT_TLD}"


def _verdict_row(target_id, host):
    return {
        "target_id": target_id,
        "host": host,
        "resolution_status": "RESOLVES",
        "rdap_status": "NOT_APPLICABLE",
        "judged_host": host,
        "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {
            "takeoverable": False,
            "method": "PROVIDER_FINGERPRINT",
            "platform": "Netlify",
            "confidence": "low",
            "review": True,
        },
    }


def _write_run(runs_root, run_id, rows):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _running_server(db_path, runs_dir, recheck_transport=None, now_fn=None):
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_dir, recheck_transport=recheck_transport, now_fn=now_fn,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def _post(srv, path, fields):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        body = urlencode(fields)
        conn.request("POST", path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def _recording_transport(status=200):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(status, text="ok")

    return seen, httpx.MockTransport(handler)


# --- AC1 (+ first half of AC3): rendering issues nothing; one activation issues exactly one GET ---

def test_rendering_issues_no_request_and_one_activation_issues_exactly_one_get(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_REVIEWER_CONTACT", _CONTACT)
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    seen, transport = _recording_transport()
    srv = _running_server(db_path, runs_root, recheck_transport=transport)
    try:
        status, _body = _get(srv, f"/review?target={_TARGET}&host={_HOST}")
        assert status == 200
        assert seen == []  # selecting/rendering a row must never itself probe it

        status, body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "action": "recheck",
        })
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    assert len(seen) == 1
    req = seen[0]
    assert req.method == "GET"
    assert req.headers["user-agent"] == config.user_agent_for(_CONTACT)
    assert "HTTP 200" in body


# --- AC2: the configured contact never rides on the wire or on the page ----

def test_recheck_never_carries_or_renders_the_contact_address(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_REVIEWER_CONTACT", _CONTACT)
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    seen, transport = _recording_transport()
    srv = _running_server(db_path, runs_root, recheck_transport=transport)
    try:
        status, body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "action": "recheck",
        })
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    assert len(seen) == 1
    header_blob = " ".join(f"{k}: {v}" for k, v in seen[0].headers.items())
    assert _CONTACT not in header_blob
    assert not _REAL_ADDRESS_RE.findall(header_blob)
    assert not _REAL_ADDRESS_RE.findall(body)


# --- AC3 (second half): exactly one control, one activation each -----------

def test_recheck_control_is_a_single_form_with_one_submit_button_labelled_live():
    runs_root_rows = [_verdict_row(_TARGET, _HOST)]
    # render_body needs a run directory on disk; build one under a tmp dir
    # local to this test rather than a fixture, since only the shape of the
    # control (never a real query) is being asserted here.
    with tempfile.TemporaryDirectory() as tmp:
        runs_root = os.path.join(tmp, "runs")
        _write_run(runs_root, "2026-08-22-run", runs_root_rows)
        body = review.render_body(runs_root, selected=(_TARGET, _HOST))

    forms = re.findall(r"<form\b[^>]*>.*?</form>", body, re.DOTALL)
    recheck_forms = [f for f in forms if 'name="action" value="recheck"' in f]
    assert len(recheck_forms) == 1, forms

    form = recheck_forms[0]
    assert 'method="post"' in form
    buttons = re.findall(r"<button\b[^>]*type=\"submit\"[^>]*>[^<]*</button>", form)
    assert len(buttons) == 1, form
    assert "live" in buttons[0].lower()
    # no batch affordance: exactly one target_id/host pair named in the form
    assert form.count('name="target_id"') == 1
    assert form.count('name="host"') == 1


# --- AC4: the per-host window is honoured, on an injected clock ------------

def test_second_activation_within_the_per_host_window_waits_on_the_injected_clock():
    clock = [0.0]
    waits = []

    def time_fn():
        return clock[0]

    def sleep_fn(seconds):
        waits.append(seconds)
        clock[0] += seconds

    throttle = recheck.HostRecheckThrottle(
        per_host_delay=1.0, global_rate=1_000_000, time_fn=time_fn, sleep_fn=sleep_fn,
    )
    throttle.wait_for("a.example")
    assert waits == []  # first activation never waits

    clock[0] += 0.2  # only 0.2s of the 1.0s window has elapsed
    throttle.wait_for("a.example")
    assert waits == [0.8]


def test_global_rate_gap_is_enforced_across_different_hosts():
    clock = [0.0]
    waits = []

    def time_fn():
        return clock[0]

    def sleep_fn(seconds):
        waits.append(seconds)
        clock[0] += seconds

    # per-host delay set to 0 so only the global gap is under test.
    throttle = recheck.HostRecheckThrottle(
        per_host_delay=0.0, global_rate=10, time_fn=time_fn, sleep_fn=sleep_fn,  # 0.1s gap
    )
    throttle.wait_for("a.example")
    assert waits == []

    throttle.wait_for("b.example")  # a different host, same global bucket
    assert waits == [0.1]


# --- AC5: source-level - GET only, nothing that could create a resource ----

def test_recheck_module_issues_no_method_other_than_get():
    import analysis.recheck as recheck_module
    text = open(recheck_module.__file__).read()

    for banned in ("post(", "put(", "delete(", "patch(", ".request("):
        assert banned not in text, f"{banned!r} found in analysis/recheck.py"
    assert "client.get(" in text

    resource_verb_re = re.compile(
        r"\b(?:register|claim|purchase|provision|buy)[a-zA-Z_]*\s*\(", re.IGNORECASE
    )
    assert not resource_verb_re.findall(text)


# --- Error path: a failed probe is shown, never retried ---------------------

def test_a_failed_probe_is_shown_as_an_error_not_retried(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_REVIEWER_CONTACT", _CONTACT)
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    seen = []

    def handler(request):
        seen.append(request)
        raise httpx.ConnectError("connection refused", request=request)

    transport = httpx.MockTransport(handler)
    srv = _running_server(db_path, runs_root, recheck_transport=transport)
    try:
        status, body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "action": "recheck",
        })
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    assert len(seen) == 1
    assert "Live re-check failed" in body


# --- No configured contact: refused before any request is issued -----------

def test_recheck_without_a_configured_contact_issues_no_request(tmp_path, monkeypatch):
    monkeypatch.delenv("DARKHOSTS_REVIEWER_CONTACT", raising=False)
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    seen, transport = _recording_transport()
    srv = _running_server(db_path, runs_root, recheck_transport=transport)
    try:
        status, body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "action": "recheck",
        })
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    assert seen == []
    assert "Live re-check failed" in body
