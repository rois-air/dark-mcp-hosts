"""R14: a recorded decision must be visible on the NEXT GET, not only in the
POST response. The page cache stamps `db_path`'s mtime/size, but
`decisions.write_decision` commits under WAL while the server's per-thread
reader (D44's `get_conn`) is held open for the server's whole life - it is
never the last connection closed, so no checkpoint runs and the main file's
stat never moves. Fully offline: every db and run directory is built fresh
under tmp_path.
"""
import http.client
import json
import os
import threading
import time
from urllib.parse import urlencode

from analysis import decisions, load, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_TARGET = "netlify1.example:443"
_HOST = "netlify1.example"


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
            "takeoverable": False, "method": "PROVIDER_FINGERPRINT",
            "platform": "Netlify", "confidence": "low", "review": True,
        },
    }


def _write_run(runs_root, run_id, rows):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _running_server(db_path, runs_dir):
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_dir, now_fn=lambda: "2026-08-24T00:00:00+00:00",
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


def test_a_decision_recorded_by_post_is_visible_on_the_next_get(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    srv = _running_server(db_path, runs_root)
    try:
        review_url = f"/review?target={_TARGET}&host={_HOST}"

        status, first_get = _get(srv, review_url)
        assert status == 200
        assert "Recorded decision" not in first_get

        status, post_body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "decision": "confirmed",
            "reason": "verified live handshake",
        })
        assert status == 200
        assert "Recorded decision: confirmed" in post_body

        status, second_get = _get(srv, review_url)
        assert status == 200
        # AC1: the recorded decision reaches the second GET, not only the POST.
        assert "Recorded decision: confirmed" in second_get
        # AC2 (negative case pinning the actual bug): a stale cache would
        # replay `first_get` byte-for-byte on the second GET.
        assert second_get != first_get

        # AC2 (queue view): the bare queue's cache entry is a different
        # query string/key, but it must not go on serving whatever was
        # cached before the write either.
        status, queue_after = _get(srv, "/review")
        assert status == 200
        assert queue_after  # renders at all - no exception from the new stamp shape
    finally:
        srv.shutdown()
        srv.server_close()


def test_an_unrelated_cached_route_still_serves_from_cache_after_a_decision_write(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    srv = _running_server(db_path, runs_root)
    try:
        status, funnel_before = _get(srv, "/funnel")
        assert status == 200

        status, _body = _post(srv, "/review", {
            "target_id": _TARGET, "host": _HOST, "decision": "confirmed",
            "reason": "verified live handshake",
        })
        assert status == 200

        sabotaged = []

        def explode():
            sabotaged.append(1)
            raise AssertionError("a decision write must not evict an unrelated route's cache")

        srv.get_conn = explode
        status, funnel_after = _get(srv, "/funnel")
        assert (status, funnel_after) == (200, funnel_before)
        assert sabotaged == []
    finally:
        srv.shutdown()
        srv.server_close()


def test_the_stamp_hazard_a_held_reader_hides_the_write_from_stat_but_not_from_the_chosen_stamp(tmp_path):
    """Proves the actual mechanism, independent of the HTTP layer: with a
    read-only connection held open (D44's shape), a committed decision write
    leaves `db_path`'s mtime and size unchanged, yet `decision_store_stamp`
    - the property `cache_key` now folds into the review route's key -
    changes. A cache_key built only from os.stat(db_path) would not."""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)

    reader = server.load_readonly_connection(db_path)
    try:
        reader.execute("SELECT 1").fetchone()  # pins a WAL reader mark
        stamp_before = decisions.decision_store_stamp(reader)
        stat_before = os.stat(db_path)

        decisions.write_decision(
            _TARGET, _HOST, "confirmed", "checked", "reviewer",
            "2026-08-24T00:00:00Z", "2026-08-22-run", db_path=db_path,
        )

        stat_after = os.stat(db_path)
        stamp_after = decisions.decision_store_stamp(reader)

        assert (stat_before.st_mtime_ns, stat_before.st_size) == (stat_after.st_mtime_ns, stat_after.st_size)
        assert stamp_after != stamp_before
    finally:
        reader.close()


def test_reloading_the_census_still_invalidates_every_route_including_review(tmp_path):
    """The fix must not turn into a review-only special case that stops
    reacting to the config-level stamp (a rewritten DB, D-story precedent)."""
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(_TARGET, _HOST)])

    srv = _running_server(db_path, runs_root)
    try:
        status, _first = _get(srv, "/review")
        assert status == 200

        os.utime(db_path, (time.time() + 5, time.time() + 5))

        sabotaged = []

        def explode():
            sabotaged.append(1)
            raise AssertionError("a rewritten census must still bust the cache")

        srv.get_conn = explode
        status, _second = _get(srv, "/review")
        assert status == 500  # sabotage tripped - proves the stamp did change
        assert sabotaged == [1]
    finally:
        srv.shutdown()
        srv.server_close()
