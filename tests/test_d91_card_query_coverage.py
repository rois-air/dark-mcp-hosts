"""D91: two `/runs` cards ("1 host carries disagreeing verdicts within a
single snapshot" and "N runs, funneled separately") shipped a factual table
with neither a collapsed query nor a caveat - D10 req[1] defines a card as
heading / meaning / table / SQL COLLAPSED IN <details> / follow-ups, and D10
AC[2] ("every card's <details> SQL reproduces that card's rows") passes
vacuously on a card that has no <details> at all, which is how this
survived.

This is the reusable generalisation, not a fix scoped to those two
headings by name: it discovers every `div.card` on every route from the
rendered DOM (never a hardcoded heading list), and fails on ANY card that
renders a `<table>` with no non-empty `<details><pre>` beside it - so a
future card regresses the same way this test catches it, not just these two.

Fully offline: fixtures already committed under tests/fixtures/ (the D33
disagreement pair, reused here to force the disagreement card's `<table>`
branch - a zero-disagreement fixture would only exercise the trivially
detail-less "0 hosts" case). No network, no live DB, no `claude` subprocess.
"""
import os
import re
import sqlite3
import threading

import pytest

from analysis import load, runs, server

HERE = os.path.dirname(__file__)
FIXTURE_A = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_B = os.path.join(HERE, "fixtures", "analysis_snapshot_2")
FIXTURE_LEGACY = os.path.join(HERE, "fixtures", "analysis_snapshot_d11_legacy")
FIXTURE_D33_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d33_a")
FIXTURE_D33_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d33_b")

_DIV_OPEN_RE = re.compile(r"<div\b[^>]*>")
_DIV_CLOSE_RE = re.compile(r"</div>")
_CARD_OPEN_RE = re.compile(r'<div class="card"[^>]*>')


def _iter_cards(html_text):
    """Every top-level `div.card` block's FULL inner HTML, found by counting
    nested `<div>`/`</div>` tags from each card's own opening tag - so a card
    that itself nests other divs (the per-run funnels' `.bands`, the
    followups block) is captured whole rather than truncated at the first
    nested `</div>`. This is the DOM-discovery the acceptance criterion
    requires: a heading string is never hardcoded, so a new card can't skip
    the check by construction."""
    out = []
    pos = 0
    while True:
        m = _CARD_OPEN_RE.search(html_text, pos)
        if not m:
            break
        depth = 1
        scan = m.end()
        while depth > 0:
            next_open = _DIV_OPEN_RE.search(html_text, scan)
            next_close = _DIV_CLOSE_RE.search(html_text, scan)
            assert next_close, "unbalanced <div> inside a div.card block"
            if next_open and next_open.start() < next_close.start():
                depth += 1
                scan = next_open.end()
            else:
                depth -= 1
                scan = next_close.end()
        out.append(html_text[m.start():scan])
        pos = scan
    return out


def _heading_of(card_html):
    m = re.search(r"<h[23][^>]*>(.*?)</h[23]>", card_html, re.DOTALL)
    return re.sub(r"<[^>]+>", "", m.group(1)) if m else "(no heading)"


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_A, FIXTURE_B, FIXTURE_LEGACY, FIXTURE_D33_A, FIXTURE_D33_B):
        load.load_snapshot(fixture, path)
    return path


def _running_server(db_path):
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _get(srv, path):
    import http.client
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def test_every_table_bearing_card_has_a_nonempty_details_query_on_every_route(db_path):
    srv = _running_server(db_path)
    try:
        conn = sqlite3.connect(db_path)
        try:
            snapshot = runs.latest_snapshot(conn)
        finally:
            conn.close()
        responses = {}
        for path in ("/funnel", "/targets", "/runs", f"/drill?snapshot={snapshot}"):
            status, body = _get(srv, path)
            assert status == 200
            responses[path] = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)

        # /targets renders no div.card at all (it's a filterable table, not
        # a findings-led page) - only the card-bearing routes are required
        # to yield at least one card, so the DOM scan itself is proven live.
        cards_by_path = {path: _iter_cards(body) for path, body in responses.items()}
        for path in ("/funnel", "/runs", f"/drill?snapshot={snapshot}"):
            assert cards_by_path[path], f"{path}: no div.card discovered - the DOM scan itself is broken"

        checked_any_table = False
        for path, found_cards in cards_by_path.items():
            for card_html in found_cards:
                if "<table" not in card_html:
                    continue
                checked_any_table = True
                heading = _heading_of(card_html)
                assert "<details>" in card_html, (
                    f"{path}: card {heading!r} renders a <table> with no collapsed "
                    "<details> query beside it"
                )
                details = re.search(r"<details>.*?<pre>(.*?)</pre>.*?</details>", card_html, re.DOTALL)
                assert details and details.group(1).strip(), (
                    f"{path}: card {heading!r} has a <details> whose <pre> is empty"
                )
        assert checked_any_table, "fixture set produced no table-bearing card at all - test is vacuous"
    finally:
        srv.shutdown()
        srv.server_close()


def test_disagreement_card_carries_the_collapsed_query_it_previously_lacked(db_path):
    # D91's own named example: the D33 fixture pair's disagree.example forces
    # this card's <table> branch (a zero-disagreement fixture would only
    # exercise the detail-less "0 hosts" case, which this test would then
    # pass vacuously).
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/runs")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)
        assert "disagreeing verdicts within a single snapshot" in body
        card = next(
            c for c in _iter_cards(body)
            if "disagreeing verdicts within a single snapshot" in c
        )
        assert "<table" in card
        assert "<details>" in card
        pre = re.search(r"<details>.*?<pre>(.*?)</pre>", card, re.DOTALL).group(1)
        assert pre.strip()
        assert "FROM verdicts" in pre
        assert 'class="caveat"' in card
    finally:
        srv.shutdown()
        srv.server_close()
