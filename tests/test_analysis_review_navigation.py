"""R13: the queue is navigable and a posted decision must name a row that
exists.

As committed, /review rendered zero anchors and zero forms - every row
was reachable only by hand-typing a query string - and the POST handler
tolerated a target/host pair matching no verdict row, storing a decision
with a NULL run id that R09's staleness check can never resolve against.

Fully offline: every run directory and every census db is built fresh
under tmp_path, and nothing here touches a host, a resolver or `claude`.
"""
import http.client
import json
import os
import re
import sqlite3
import threading
from urllib.parse import parse_qsl, urlencode, urlsplit

from analysis import decisions, load, review, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_LINK_RE = re.compile(r'href="(/review\?[^"]*)"')


def _verdict_row(target_id, host, resolution_status, method, platform, confidence,
                  takeoverable=False, review_flag=False):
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


def _extract_links(body):
    """Every /review link's query string, parsed into a dict - the page
    carries no other anchors, so this is exactly the set of navigation
    links the queue rendered."""
    return [dict(parse_qsl(urlsplit(href).query)) for href in _LINK_RE.findall(body)]


def _running_server(db_path, runs_dir, now_fn=None):
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_dir, now_fn=now_fn,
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


def _row_count(db_path):
    if not os.path.exists(db_path):
        return 0
    conn = sqlite3.connect(db_path)
    try:
        decisions.ensure_schema(conn)
        return conn.execute("SELECT COUNT(*) FROM review_decision").fetchone()[0]
    finally:
        conn.close()


# --- AC1: every listed row carries a link that round-trips to itself -------

def test_every_listed_row_link_round_trips_to_its_own_target_and_host(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [
        _verdict_row("verify1.example:443", "verify1.example", "DANGLING_CNAME",
                     "PROVIDER_FINGERPRINT", "Heroku", "medium", takeoverable=True),
        _verdict_row("verify2.example:443", "verify2.example", "DANGLING_CNAME",
                     "PROVIDER_FINGERPRINT", "Heroku", "medium", takeoverable=True),
        _verdict_row("resolve1.example:443", "resolve1.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
    ]
    _write_run(runs_root, "2026-08-22-nav-run", rows)

    body = review.render_body(runs_root)
    links = _extract_links(body)
    pairs_found = {(l.get("target"), l.get("host")) for l in links}

    expected = {(r["target_id"], r["host"]) for r in rows}
    assert expected.issubset(pairs_found), (expected, pairs_found)


# --- AC2: following one such link over HTTP renders exactly that pair's panel ---

def test_following_a_queue_link_over_http_renders_that_pairs_panel(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    rows = [
        _verdict_row("resolve1.example:443", "resolve1.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
        _verdict_row("resolve2.example:443", "resolve2.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
    ]
    _write_run(runs_root, "2026-08-22-nav-run", rows)

    srv = _running_server(db_path, runs_root)
    try:
        _status, index_body = _get(srv, "/review")
        links = _LINK_RE.findall(index_body)
        target_link = next(l for l in links if "resolve1.example" in l)

        status, body = _get(srv, target_link)
    finally:
        srv.shutdown()
        srv.server_close()

    assert status == 200
    assert '<code>resolve1.example:443</code>' in body
    # Not the sibling row's panel.
    evidence_start = body.index('<div class="region evidence">')
    evidence = body[evidence_start:]
    assert "resolve2.example" not in evidence


# --- AC3: a posted pair matching no verdict row is refused, store untouched ---

def test_posting_a_pair_with_no_matching_verdict_row_is_refused(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-nav-run", [
        _verdict_row("resolve1.example:443", "resolve1.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
    ])

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": "nonexistent.example:443", "host": "nonexistent.example",
            "decision": "confirmed", "reason": "should never be reached",
        })
    finally:
        srv.shutdown()
        srv.server_close()

    assert 400 <= status < 500, status
    assert _row_count(db_path) == before


def test_posting_a_pair_whose_host_does_not_match_the_row_is_refused(tmp_path):
    """The target_id exists, but under a different host - the exact shape
    a crafted request bypassing the rendered links would take."""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-nav-run", [
        _verdict_row("resolve1.example:443", "resolve1.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
    ])

    before = _row_count(db_path)
    srv = _running_server(db_path, runs_root)
    try:
        status, _body = _post(srv, "/review", {
            "target_id": "resolve1.example:443", "host": "impersonator.example",
            "decision": "confirmed", "reason": "should never be reached",
        })
    finally:
        srv.shutdown()
        srv.server_close()

    assert 400 <= status < 500, status
    assert _row_count(db_path) == before


# --- AC4: a host-NULL row's link carries no host param at all --------------

def test_host_null_link_carries_no_host_param(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row(f"dead{i}.example:443") for i in range(3)]
    _write_run(runs_root, "2026-08-22-nav-hostnull-run", rows)

    body = review.render_body(runs_root)
    links = _LINK_RE.findall(body)
    assert links, body
    for href in links:
        parsed = dict(parse_qsl(urlsplit(href).query))
        # Absent entirely - never the empty string, never the text "None".
        assert "host" not in parsed, href

    # And it still round-trips: the one link present names a real
    # host-NULL row's target id.
    target_ids = {r["target_id"] for r in rows}
    parsed = dict(parse_qsl(urlsplit(links[0]).query))
    assert parsed["target"] in target_ids


def test_host_null_link_selects_the_same_row_the_queue_listed(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row("dead0.example:443")]
    _write_run(runs_root, "2026-08-22-nav-hostnull-run", rows)

    srv = _running_server(db_path, runs_root)
    try:
        _status, index_body = _get(srv, "/review")
        href = _LINK_RE.findall(index_body)[0]
        status, body = _get(srv, href)
    finally:
        srv.shutdown()
        srv.server_close()

    assert status == 200
    evidence_start = body.index('<div class="region evidence">')
    evidence = body[evidence_start:]
    assert '<code>dead0.example:443</code>' in evidence
