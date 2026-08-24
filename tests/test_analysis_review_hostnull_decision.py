"""R15: the host-NULL population is offered no decision control at all.

R04 already established that a host-NULL row is unadjudicated by
construction - no dark name existed, so no question was posed. This file
checks the other half: the evidence panel for a SELECTED host-NULL row must
render that explanation and no control capable of posting a decision, group
scope must never sweep a host-NULL pair into a host-carrying row's decision,
and the server refuses a decision posted for a host-NULL pair outright.

Offline throughout: every run directory is built fresh under `tmp_path`, and
no host/resolver/claude is ever touched.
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


def _host_null_row(target_id, rdap_status="INCONCLUSIVE"):
    """The exact shape s4_takeover.py writes for a DEAD_A_RECORD target with
    no dark hostname to judge."""
    return {
        "target_id": target_id,
        "host": None,
        "resolution_status": "DEAD_A_RECORD",
        "rdap_status": rdap_status,
        "judged_host": None,
        "provenance": None,
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {
            "takeoverable": False, "method": "NONE", "platform": None,
            "confidence": "low", "review": True,
        },
    }


def _write_run(runs_root, run_id, rows):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _extract_evidence(body):
    start = body.index('<div class="region evidence">')
    return body[start:]


# --- AC1/AC2: a host-NULL selection renders no control; a host-carrying one does ---

def test_host_null_selection_renders_no_decision_or_scope_control(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row("dead0.example:443")]
    rows.append(_verdict_row("resolve1.example:443", "resolve1.example"))
    _write_run(runs_root, "2026-08-22-run", rows)

    body = review.render_body(runs_root, selected=("dead0.example:443", None))
    evidence = _extract_evidence(body)

    assert not re.findall(r'<input[^>]*name="decision"', evidence), evidence
    assert not re.findall(r'<input[^>]*name="scope"', evidence), evidence
    assert not re.findall(r'<button[^>]*class="btn save"', evidence), evidence
    assert "Nothing has been asked about this pair" in evidence


def test_host_carrying_selection_in_the_same_fixture_renders_both_controls(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row("dead0.example:443")]
    # Two members so the group scope control has something to render -
    # AC2 needs both the decision control and the scope control present.
    rows.append(_verdict_row("resolve1.example:443", "resolve1.example"))
    rows.append(_verdict_row("resolve2.example:443", "resolve2.example"))
    _write_run(runs_root, "2026-08-22-run", rows)

    body = review.render_body(runs_root, selected=("resolve1.example:443", "resolve1.example"))
    evidence = _extract_evidence(body)

    decision_inputs = re.findall(r'<input[^>]*name="decision"[^>]*>', evidence)
    assert len(decision_inputs) == 3, evidence
    assert re.findall(r'<input[^>]*name="scope"', evidence), evidence
    assert re.findall(r'<button[^>]*class="btn save"', evidence), evidence


# --- AC3 (negative): server refuses a decision posted for a host-NULL pair ---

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


def test_decision_posted_for_a_host_null_pair_is_refused(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_host_null_row("dead0.example:443")])

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        # No `host` field at all - exactly what the UI sends for one of
        # these, since `_decision_bar_html` omits the hidden input entirely.
        status, _body = _post(srv, "/review", {
            "target_id": "dead0.example:443", "decision": "confirmed", "reason": "checked",
        })
        assert status == 400
    finally:
        srv.shutdown()
        srv.server_close()
    assert _row_count(db_path) == before


# --- AC4: group membership for a host-carrying row never contains a host-NULL pair ---

def test_group_membership_for_a_host_carrying_row_excludes_host_null_pairs():
    # Crafted so the host-carrying row's group_key coincides EXACTLY with
    # the host-NULL rows' - group_key never looks at host, so this is the
    # case that would leak without the fix.
    host_carrying = _verdict_row(
        "collide.example:443", "collide.example",
        resolution_status="DEAD_A_RECORD", method="NONE", platform=None, confidence="low",
    )
    rows = [host_carrying] + [_host_null_row(f"dead{i}.example:443") for i in range(3)]

    pairs = review.group_members(rows, "collide.example:443", "collide.example")

    assert all(host is not None for _target, host in pairs), pairs
    assert ("collide.example:443", "collide.example") in pairs
