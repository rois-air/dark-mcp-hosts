"""D93: /drill's run picker used to render AFTER the content it selects -
the h2 naming the run, the state-partition card, its <details> and its
follow-ups all preceded `<form class="run-picker">`, so the one control
that changes which run the screen is about sat below essentially all of
that run's content.

Asserted on parsed element positions in the rendered DOM, over real HTTP
responses with <style> stripped first, never on a CSS property - a
`display:flex` on `.run-picker` would satisfy neither the story nor this
test.

Fully offline: fixtures already committed under tests/fixtures/. No
network, no live DB, no `claude` subprocess.
"""
import http.client
import os
import re
import sqlite3
import threading

import pytest

from analysis import load, runs, server

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_2")

_CARD_OPEN_RE = re.compile(r'<div class="card"[^>]*>')
_PICKER_OPEN_RE = re.compile(r'<form class="run-picker"[^>]*>')


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B):
        load.load_snapshot(fixture, path)
    return path


def _running_server(db_path):
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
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


def test_run_picker_precedes_the_first_card_on_drill(db_path):
    srv = _running_server(db_path)
    try:
        conn = sqlite3.connect(db_path)
        try:
            snapshot = runs.latest_snapshot(conn)
        finally:
            conn.close()
        status, body = _get(srv, f"/drill?snapshot={snapshot}")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)

        picker_match = _PICKER_OPEN_RE.search(body)
        card_match = _CARD_OPEN_RE.search(body)
        assert picker_match, "form.run-picker not found in rendered /drill"
        assert card_match, "div.card not found in rendered /drill"
        assert picker_match.start() < card_match.start(), (
            "form.run-picker must precede the first div.card in document order"
        )
    finally:
        srv.shutdown()
        srv.server_close()


def test_run_picker_precedes_first_card_when_no_run_selected(tmp_path):
    empty_db_path = str(tmp_path / "empty.sqlite")
    load.load_snapshot(FIXTURE_A, empty_db_path)
    conn = sqlite3.connect(empty_db_path)
    conn.execute("DELETE FROM state")
    conn.execute("DELETE FROM seed")
    conn.commit()
    conn.close()
    srv = _running_server(empty_db_path)
    try:
        status, body = _get(srv, "/drill")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)

        picker_match = _PICKER_OPEN_RE.search(body)
        assert picker_match, "form.run-picker not found on the no-run-selected branch"
        # this branch renders no div.card - the picker only has to precede
        # the h2/text it introduces.
        h2_match = re.search(r"<h2>No run selected</h2>", body)
        assert h2_match
        assert picker_match.start() < h2_match.start()
    finally:
        srv.shutdown()
        srv.server_close()
