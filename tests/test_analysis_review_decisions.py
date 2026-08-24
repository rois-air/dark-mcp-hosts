"""R07: the decision bar - no default, no auto-advance, reason mandatory on
reject, and one decision can resolve a whole group.

Fully offline: every run directory and every census db is built fresh under
tmp_path, and the `claude` binary is never touched (this screen has no chat
panel at all).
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

# Same pattern as tests/test_detection_only.py's REAL_ADDRESS_RE - kept
# local rather than imported so this file has no cross-test-module import.
_REAL_ADDRESS_RE = re.compile(
    r"\b[\w.+-]+@(?!example\.(?:com|org|net)\b)(?!\w+\.example\b)[\w.-]+\.[a-z]{2,}\b",
    re.IGNORECASE)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_TARGET = "netlify1.example:443"
_HOST = "netlify1.example"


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


# --- AC1: three equal, unselected decision controls, same element type -----

def test_decision_controls_are_unselected_and_share_the_same_element_type(tmp_path):
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    body = review.render_body(runs_root, selected=(_TARGET, _HOST))
    deck = _extract_deck(body)

    decision_inputs = re.findall(r'<input type="radio" name="decision"[^>]*>', deck)
    assert len(decision_inputs) == 3, deck
    values = [re.search(r'value="(\w+)"', tag).group(1) for tag in decision_inputs]
    assert set(values) == {"confirmed", "rejected", "unknown"}
    for tag in decision_inputs:
        assert "checked" not in tag, tag
        assert "class=" not in tag, tag  # same emphasis - no per-control styling


# --- AC2: a crafted reject-with-no-reason POST is refused and leaves the store unchanged ---

def test_reject_with_no_reason_bypassing_the_form_is_refused(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "decision": "rejected", "reason": "",
        })
        assert status == 400
    finally:
        srv.shutdown()
        srv.server_close()
    assert _row_count(db_path) == before


# --- AC3: a valid decision leaves the same target on screen, now carrying it ---

def test_valid_decision_shows_the_same_target_with_its_decision_recorded(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    srv = _running_server(db_path, runs_root, now_fn=lambda: "2026-08-24T00:00:00+00:00")
    try:
        status, body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "decision": "confirmed",
            "reason": "verified live handshake",
        })
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    assert f'<code>{_TARGET}</code>' in body  # same target, no auto-advance
    assert "Recorded decision: confirmed" in body
    assert "verified live handshake" in body


# --- AC4: a group decision writes one row per group member, superseding only one ---

def test_group_decision_writes_one_row_per_member_and_supersede_is_isolated(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    rows = [
        _verdict_row("g1.example:443", "g1.example"),
        _verdict_row("g2.example:443", "g2.example"),
        _verdict_row("g3.example:443", "g3.example"),
    ]
    _write_run(runs_root, "2026-08-22-run", rows)

    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": "g1.example:443", "host": "g1.example", "decision": "confirmed",
            "reason": "whole Netlify batch checked", "scope": "group",
        })
        assert status == 200

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        live = {
            r["target_id"]: dict(r)
            for r in conn.execute(
                "SELECT * FROM review_decision WHERE superseded_by IS NULL"
            ).fetchall()
        }
        conn.close()
        assert set(live) == {"g1.example:443", "g2.example:443", "g3.example:443"}
        for row in live.values():
            assert row["reason"] == "whole Netlify batch checked"
            assert row["verdict"] == "confirmed"

        # Supersede just g2 - g1 and g3 must be untouched. g2 is still a
        # member of a 3-row group (R24), so an explicit scope is required.
        status, _body = _post(srv, "/review", {
            "target_id": "g2.example:443", "host": "g2.example", "decision": "rejected",
            "reason": "false positive on closer look", "scope": "single",
        })
        assert status == 200

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        live_after = {
            r["target_id"]: dict(r)
            for r in conn.execute(
                "SELECT * FROM review_decision WHERE superseded_by IS NULL"
            ).fetchall()
        }
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    assert live_after["g1.example:443"]["id"] == live["g1.example:443"]["id"]
    assert live_after["g3.example:443"]["id"] == live["g3.example:443"]["id"]
    assert live_after["g2.example:443"]["verdict"] == "rejected"
    assert live_after["g2.example:443"]["id"] != live["g2.example:443"]["id"]


# --- AC5: no email address anywhere on the rendered page -------------------

def test_rendered_page_carries_no_email_address(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    # F20: a ".example" domain is exactly what _REAL_ADDRESS_RE excludes by
    # design (so tests/docs can show a placeholder shape), so the
    # findall()-based half of this guard could never fire regardless of
    # what the code rendered. Assembled from parts at runtime, with a
    # domain the pattern does NOT exclude, so it both actually matches the
    # guard and is never a literal real-shaped address committed to the tree.
    _user, _domain, _tld = "reallyaperson", "realcompany", "com"
    os.environ["DARKHOSTS_REVIEWER_CONTACT"] = f"{_user}@{_domain}.{_tld}"
    try:
        # GET rendering (no decision saved yet).
        get_body = review.render_body(runs_root, selected=(_TARGET, _HOST))
        assert not _REAL_ADDRESS_RE.findall(get_body), get_body
        assert "reallyaperson" not in get_body

        # POST round-trip - the real path where `reviewer` is actually
        # written to the store and read back for display.
        srv = _running_server(db_path, runs_root)
        try:
            status, post_body = _post(srv, "/review", {
                "target_id": _TARGET, "host": _HOST, "decision": "confirmed",
                "reason": "checked",
            })
            assert status == 200
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        del os.environ["DARKHOSTS_REVIEWER_CONTACT"]

    assert not _REAL_ADDRESS_RE.findall(post_body), post_body
    assert "reallyaperson" not in post_body
