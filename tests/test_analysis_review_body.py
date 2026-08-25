"""R06: response bodies render as escaped text, and for the rows a
platform fingerprint never decided, that body is shown first - above
stage 1, never behind a disclosure.

AC1 is the one criterion this story asks to be driven over real HTTP;
every other AC drives `review.render_target_panel` directly, matching
R05's own test style. Offline throughout: every run directory is built
fresh under `tmp_path`, and the fixture census db is the same tiny
snapshot every other server test uses.
"""
import html.parser
import http.client
import json
import os
import threading
from urllib.parse import urlencode

from analysis import load, pipeline_reader as pr, review, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_TARGET = "mcp.example-stand-in.com:443"
_HOST = "mcp.example-stand-in.com"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def _capture(path="/", layer_reached="http", http_status=404, body_snippet=""):
    return {
        "target_id": _TARGET, "host": _HOST, "path": path, "probe_mode": "LEGACY",
        "method": "LEGACY", "layer_reached": layer_reached, "http_status": http_status,
        "headers": {"server": "nginx"}, "body_snippet": body_snippet, "tier": None,
        "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z",
    }


def _verdict_row(platform=None, takeoverable=False, confidence="low", method="NONE"):
    return {
        "target_id": _TARGET, "host": _HOST, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": _HOST, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": takeoverable, "method": method, "platform": platform,
                    "confidence": confidence, "review": False},
    }


def _build_run(run_dir, captures=None, verdicts=None):
    run_dir = str(run_dir)
    if captures is not None:
        _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), captures)
    if verdicts is not None:
        _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    return run_dir


def _extract_evidence_region(body):
    """The `<div class="region evidence">...</div>` block, located
    structurally by counting div open/close tags - never by a page-wide
    substring search, since the malicious payload's own markup would
    otherwise be a false match for "the response" as a whole."""
    marker = '<div class="region evidence">'
    start = body.index(marker)
    pos = start
    depth = 0
    while True:
        next_open = body.find("<div", pos)
        next_close = body.find("</div>", pos)
        if next_close == -1:
            raise AssertionError("unbalanced div nesting in rendered body")
        if next_open != -1 and next_open < next_close:
            depth += 1
            pos = next_open + 4
        else:
            depth -= 1
            pos = next_close + len("</div>")
            if depth == 0:
                return body[start:pos]


class _FullPageScan(html.parser.HTMLParser):
    """Every start tag and every attribute value in a document - used to
    assert an attacker-controlled body never became a live tag or leaked
    into an attribute."""

    def __init__(self):
        super().__init__()
        self.tags = []
        self.attr_values = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attr_values.extend(v for _, v in attrs if v is not None)

    handle_startendtag = handle_starttag


def _find_pre_containing(body, marker):
    """The content of the `<pre>...</pre>` element whose text contains
    `marker`, found by scanning every `<pre>` block in document order -
    never by a page-wide substring search on `marker` itself, since the
    surrounding `<p>` prose about the body also mentions it."""
    idx = 0
    while True:
        start = body.find("<pre>", idx)
        if start == -1:
            return None
        content_start = start + len("<pre>")
        end = body.find("</pre>", content_start)
        content = body[content_start:end]
        if marker in content:
            return content
        idx = end + len("</pre>")


# --- AC1: escaped as text, driven over real HTTP, no element children -----

def test_body_escaped_over_http_and_renders_as_a_leaf_text_node(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)

    runs_root = str(tmp_path / "runs")
    marker = "CANARY7421"
    malicious_body = (
        f'<script>alert("{marker}")</script>'
        f'<img src=x onerror="alert(2)">'
        f'<div class="unclosed">{marker} said "hi\''
    )
    _build_run(
        os.path.join(runs_root, "run1"),
        captures=[_capture(body_snippet=malicious_body)],
        verdicts=[_verdict_row()],
    )

    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_root,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            query = urlencode({"target": _TARGET, "host": _HOST})
            conn.request("GET", f"/review?{query}")
            resp = conn.getresponse()
            assert resp.status == 200
            body = resp.read().decode("utf-8")
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    # Asserted on the bytes: the escaped forms are present, the raw markup is
    # not. Checked against the malicious literal specifically, not a blanket
    # "<script>" ban - the page chrome itself legitimately carries one
    # trusted <script> tag (RV34's nav-pending indicator) that has nothing
    # to do with this capture body.
    assert f'<script>alert("{marker}")</script>' not in body
    assert "<img src=x" not in body
    assert '<div class="unclosed">' not in body
    assert "&lt;script&gt;" in body
    assert "&lt;img src=x onerror=&quot;alert(2)&quot;&gt;" in body
    assert marker in body

    region = _extract_evidence_region(body)
    pre_content = _find_pre_containing(region, marker)
    assert pre_content is not None, region

    # Additionally, parsed: the pre element that carries the body is a
    # leaf - only a data event between its start and end tag.
    events = []

    class _Rec(html.parser.HTMLParser):
        def handle_starttag(self, tag, attrs):
            events.append(("start", tag))

        def handle_endtag(self, tag):
            events.append(("end", tag))

        def handle_data(self, data):
            events.append(("data", data))

    rec = _Rec()
    rec.feed(f"<pre>{pre_content}</pre>")
    rec.close()
    assert events[0] == ("start", "pre")
    assert events[-1] == ("end", "pre")
    assert all(kind == "data" for kind, _ in events[1:-1]), events


# --- AC3: no iframe anywhere, and the payload never lands in an attribute -

def test_no_iframe_and_no_attribute_carries_the_payload(tmp_path):
    marker = "CANARY9911"
    malicious_body = f'<iframe src="x"></iframe><a href="{marker}">{marker}</a>'
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet=malicious_body)],
        verdicts=[_verdict_row()],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST)

    scan = _FullPageScan()
    scan.feed(panel)
    scan.close()

    assert "iframe" not in scan.tags
    assert all(marker not in (v or "") for v in scan.attr_values)


# --- AC2: the discriminating body block has no disclosure ancestor -------

def test_discriminating_body_has_no_disclosure_ancestor(tmp_path):
    marker = "DISCRIMBODY123"
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet=f"Not Found - {marker}")],
        verdicts=[_verdict_row(platform=None)],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST)
    assert marker in panel

    # The body legitimately reappears inside stage 2's own per-capture
    # disclosure further down the panel - that occurrence is expected and
    # not what this AC is about. What must hold ancestor-free is the FIRST
    # occurrence, which is the discriminating block this story adds, shown
    # before any stage.
    stack = []
    ancestors_at_first_occurrence = []

    class _Ancestors(html.parser.HTMLParser):
        def handle_starttag(self, tag, attrs):
            stack.append(tag)

        def handle_endtag(self, tag):
            if stack and stack[-1] == tag:
                stack.pop()

        def handle_data(self, data):
            if marker in data and not ancestors_at_first_occurrence:
                ancestors_at_first_occurrence.append(stack[:])

    parser = _Ancestors()
    parser.feed(panel)
    parser.close()

    assert ancestors_at_first_occurrence, "marker never appeared in any text node"
    assert "details" not in ancestors_at_first_occurrence[0], ancestors_at_first_occurrence


# --- AC4: an unattributable body says the evidence does not decide --------

def test_unattributable_body_says_evidence_does_not_decide(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet="Not Found")],
        verdicts=[_verdict_row(platform=None)],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST)
    region = _extract_evidence_region_from_panel(panel)

    assert "the evidence does not decide" in region.lower()
    for framework in ("express", "fastapi", "nginx", "custom application"):
        assert framework not in region.lower(), (framework, region)


def _extract_evidence_region_from_panel(panel):
    marker = '<div class="card discriminating">'
    start = panel.index(marker)
    pos = start
    depth = 0
    while True:
        next_open = panel.find("<div", pos)
        next_close = panel.find("</div>", pos)
        if next_close == -1:
            raise AssertionError("unbalanced div nesting")
        if next_open != -1 and next_open < next_close:
            depth += 1
            pos = next_open + 4
        else:
            depth -= 1
            pos = next_close + len("</div>")
            if depth == 0:
                return panel[start:pos]


def test_recognized_shape_is_named_and_the_card_stops_there(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet="Cannot GET /mcp")],
        verdicts=[_verdict_row(platform=None)],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST)
    region = _extract_evidence_region_from_panel(panel)

    assert "Express" in region
    assert "does not decide" not in region.lower()
    assert "takeoverable" not in region.lower()


# --- AC5: body_snippet is labelled truncated only when it actually is -----

def test_truncated_body_carries_the_label_and_a_short_one_does_not(tmp_path):
    from darkhosts.config import BODY_SNIPPET_MAX

    truncated_dir = _build_run(
        tmp_path / "truncated",
        captures=[_capture(body_snippet="x" * BODY_SNIPPET_MAX)],
        verdicts=[_verdict_row(platform=None)],
    )
    panel = review.render_target_panel(truncated_dir, _TARGET, _HOST)
    assert "truncated by the pipeline" in panel

    short_dir = _build_run(
        tmp_path / "short",
        captures=[_capture(body_snippet="Not Found")],
        verdicts=[_verdict_row(platform=None)],
    )
    panel = review.render_target_panel(short_dir, _TARGET, _HOST)
    assert "truncated by the pipeline" not in panel
