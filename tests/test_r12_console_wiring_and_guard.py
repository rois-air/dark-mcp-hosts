"""R12: the console is reachable, and a source guard keeps the whole feature
inside the detection-only boundary.

AC1 lives here (drives the dashboard root over real HTTP, follows the new
nav tab). AC2/AC3 - the discovery guard proving itself non-vacuous - are
added to tests/test_detection_only.py itself, next to the scan they cover,
per that file's own "one source list, no separate guard file" convention
(D34's docstring).

Fully offline: the running server is a real socket bound to 127.0.0.1 on
port 0, serving a tmp_path-built runs directory - no host, resolver or
`claude` is ever touched.
"""
import http.client
import json
import os
import re
import threading

from analysis import server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_NAV_LINK_RE = re.compile(r'<a href="(/[a-z]*)" role="tab" aria-selected="(true|false)">([^<]*)</a>')


def _write_run(runs_root, run_id, rows):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _running_server(db_path, runs_dir):
    from analysis import load

    load.load_snapshot(FIXTURE_DIR, db_path)
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_dir,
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


def test_dashboard_root_nav_carries_a_review_tab_and_it_renders_the_queue(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-24-r12-run", [{
        "target_id": "r12row.example:443",
        "host": "r12row.example",
        "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE",
        "judged_host": "r12row.example",
        "provenance": "UNKNOWN",
        "checked_at": "2026-08-24T00:00:00Z",
        "verdict": {
            "takeoverable": True, "method": "PROVIDER_FINGERPRINT",
            "platform": "Heroku", "confidence": "medium", "review": False,
        },
    }])

    srv = _running_server(db_path, runs_root)
    try:
        root_status, root_body = _get(srv, "/")
        tabs = _NAV_LINK_RE.findall(root_body)
        review_tabs = [t for t in tabs if t[0] == "/review"]
        assert review_tabs, f"no /review tab in nav: {tabs}"
        assert review_tabs[0][2] == "Review"
        # The root page's own selected tab is funnel, not review - so this
        # is a genuine "not yet selected" tab being followed, not a no-op.
        assert review_tabs[0][1] == "false"

        follow_status, follow_body = _get(srv, "/review")
    finally:
        srv.shutdown()
        srv.server_close()

    assert root_status == 200
    assert 200 <= follow_status < 300, follow_status
    assert 'class="region queue"' in follow_body
    assert "r12row.example" in follow_body
    # Landing on /review selects the review tab, not a stale one.
    landed_tabs = _NAV_LINK_RE.findall(follow_body)
    landed_review = next(t for t in landed_tabs if t[0] == "/review")
    assert landed_review[1] == "true"
