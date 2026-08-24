"""R24: the deck's constraints are enforced in the browser too, and a
missing scope must never silently become the single-row scope.

Fully offline: every run directory and every census db is built fresh under
tmp_path, and `claude` is never touched.
"""
import http.client
import json
import os
import re
import sqlite3
import threading
from urllib.parse import urlencode

from analysis import decisions, load, review, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")


def _verdict_row(target_id, host, resolution_status="RESOLVES", method="PROVIDER_FINGERPRINT",
                  platform="Netlify", confidence="low", takeoverable=False, review_flag=True):
    return {
        "target_id": target_id,
        "host": host,
        "resolution_status": resolution_status,
        "rdap_status": "NOT_APPLICABLE",
        "judged_host": host,
        "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {
            "takeoverable": takeoverable,
            "method": method,
            "platform": platform,
            "confidence": confidence,
            "review": review_flag,
        },
    }


def _write_run(runs_root, run_id, rows):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _extract_deck(body):
    start = body.index('<div class="deck">')
    end = body.index("</div></div>", start) + len("</div></div>")
    return body[start:end]


def _running_server(db_path, runs_dir, now_fn=None):
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_dir, now_fn=now_fn,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _post(srv, path, fields):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        body = urlencode(fields)
        conn.request("POST", path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def _row_count(db_path):
    if not os.path.exists(db_path):
        return 0
    conn = sqlite3.connect(db_path)
    try:
        decisions.ensure_schema(conn)
        return conn.execute("SELECT COUNT(*) FROM review_decision").fetchone()[0]
    finally:
        conn.close()


# --- AC1: the decision group and the reason field carry browser-enforced constraints ---

def test_deck_carries_browser_enforced_constraints_on_decision_and_reason(tmp_path):
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row("solo.example:443", "solo.example")])

    body = review.render_body(runs_root, selected=("solo.example:443", "solo.example"))
    deck = _extract_deck(body)

    decision_inputs = re.findall(r'<input type="radio" name="decision"[^>]*>', deck)
    assert len(decision_inputs) == 3, deck
    # Every decision radio must itself carry `required` - a native
    # constraint the browser enforces without any script running.
    for tag in decision_inputs:
        assert re.search(r"\brequired\b", tag), tag

    # The reason field must be reachable by a browser-evaluated constraint
    # too, not just by the server's mandatory-on-reject check - wired
    # through the decision radios' own onchange so the browser's validation
    # state stays honest about "mandatory on reject" instead of never
    # enforcing anything at all.
    assert '<textarea id="reason-field"' in deck, deck
    for tag in decision_inputs:
        assert "reason-field" in tag and "required" in tag.split("onchange=")[1], tag


# --- AC2: a missing scope is refused for a real group, not for a lone row ---

def test_missing_scope_is_refused_for_a_multi_row_group(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    rows = [
        _verdict_row("g1.example:443", "g1.example"),
        _verdict_row("g2.example:443", "g2.example"),
        _verdict_row("g3.example:443", "g3.example"),
    ]
    _write_run(runs_root, "2026-08-22-run", rows)

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": "g1.example:443", "host": "g1.example", "decision": "confirmed",
            "reason": "checked",
            # scope deliberately omitted - g1 belongs to a 3-row group.
        })
        assert status == 400
    finally:
        srv.shutdown()
        srv.server_close()
    assert _row_count(db_path) == before


def test_missing_scope_still_succeeds_for_a_row_that_is_its_own_group(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    # A single row with a resolution_status/method/platform combination that
    # matches nothing else in this run - its own one-row group.
    lone_row = _verdict_row(
        "solo.example:443", "solo.example", resolution_status="UNREGISTERED",
        method="NONE", platform=None, confidence="high",
    )
    _write_run(runs_root, "2026-08-22-run", [lone_row])

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": "solo.example:443", "host": "solo.example", "decision": "confirmed",
            "reason": "checked",
            # scope deliberately omitted - there is no ambiguity to resolve.
        })
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()
    assert _row_count(db_path) == before + 1


# --- AC3: the existing server-side reason enforcement is retained ---

def test_reject_with_no_reason_is_still_refused_server_side_regardless_of_scope(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    rows = [
        _verdict_row("h1.example:443", "h1.example"),
        _verdict_row("h2.example:443", "h2.example"),
    ]
    _write_run(runs_root, "2026-08-22-run", rows)

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": "h1.example:443", "host": "h1.example", "decision": "rejected",
            "reason": "", "scope": "single",
        })
        assert status == 400
    finally:
        srv.shutdown()
        srv.server_close()
    assert _row_count(db_path) == before
