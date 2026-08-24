"""R11: three visual planes and a collapsible queue.

The queue is RECESSED, the evidence panel is RAISED, and the decision deck
is LIFTED OUT of the two-column grid entirely - a decision is not part of
the evidence and must not share its column. This file asserts the
structural half of that (nesting, partitioning, no script) by parsing the
rendered markup with stdlib `html.parser`, and the stylesheet half (every
token used is defined, no untokenised colour literal survives) by reading
the `<style>` block off a real running server.

Fully offline: every run directory is built fresh under `tmp_path`, and no
host/resolver/claude is ever touched - this screen has no chat panel.
"""
import http.client
import json
import os
import re
import threading
from html.parser import HTMLParser

from analysis import load, review, server

HERE = os.path.dirname(__file__)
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
        "checked_at": "2026-08-24T00:00:00Z",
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


def _two_row_fixture(runs_root):
    rows = [
        _verdict_row("heroku1.example:443", "heroku1.example", "DANGLING_CNAME",
                     "PROVIDER_FINGERPRINT", "Heroku", "medium", takeoverable=True, review_flag=False),
        _verdict_row(_TARGET, _HOST),
    ]
    _write_run(runs_root, "2026-08-24-visual-planes-run", rows)


# --- a tiny stdlib DOM, just enough to answer "is X nested inside Y" -------

class _Node:
    __slots__ = ("tag", "attrs", "parent", "children", "text")

    def __init__(self, tag, attrs, parent):
        self.tag = tag
        self.attrs = dict(attrs)
        self.parent = parent
        self.children = []
        self.text = ""


class _TreeBuilder(HTMLParser):
    _VOID = {"br", "img", "input", "hr", "meta", "link", "col", "area", "base", "embed", "source", "track", "wbr"}

    def __init__(self):
        super().__init__()
        self.root = _Node("#root", {}, None)
        self._stack = [self.root]
        self.nodes = []

    def handle_starttag(self, tag, attrs):
        node = _Node(tag, attrs, self._stack[-1])
        self._stack[-1].children.append(node)
        self.nodes.append(node)
        if tag not in self._VOID:
            self._stack.append(node)

    def handle_startendtag(self, tag, attrs):
        node = _Node(tag, attrs, self._stack[-1])
        self._stack[-1].children.append(node)
        self.nodes.append(node)

    def handle_endtag(self, tag):
        for i in range(len(self._stack) - 1, 0, -1):
            if self._stack[i].tag == tag:
                del self._stack[i:]
                return

    def handle_data(self, data):
        if self._stack[-1] is not self.root:
            self._stack[-1].text += data


def _parse(body):
    builder = _TreeBuilder()
    builder.feed(body)
    return builder


def _classes(node):
    return (node.attrs.get("class") or "").split()


def _find_all(nodes, tag=None, cls=None):
    return [
        n for n in nodes
        if (tag is None or n.tag == tag) and (cls is None or cls in _classes(n))
    ]


def _find_one(nodes, tag=None, cls=None):
    matches = _find_all(nodes, tag=tag, cls=cls)
    assert len(matches) == 1, (tag, cls, len(matches))
    return matches[0]


def _is_descendant(node, ancestor):
    p = node.parent
    while p is not None:
        if p is ancestor:
            return True
        p = p.parent
    return False


def _text_content(node):
    parts = [node.text]
    for child in node.children:
        parts.append(_text_content(child))
    return "".join(parts)


# --- AC1: the decision region is not a descendant of evidence nor of .cols -

def test_decision_deck_is_not_nested_in_evidence_or_the_two_column_grid(tmp_path):
    runs_root = str(tmp_path / "runs")
    _two_row_fixture(runs_root)

    body = review.render_body(runs_root, selected=(_TARGET, _HOST))
    tree = _parse(body)

    deck = _find_one(tree.nodes, tag="div", cls="deck")
    evidence = _find_one(tree.nodes, tag="div", cls="evidence")
    cols = _find_one(tree.nodes, tag="div", cls="cols")

    assert not _is_descendant(deck, evidence), "decision deck must not be nested in the evidence region"
    assert not _is_descendant(deck, cols), "decision deck must not be nested in the two-column grid"


# --- AC2: queue groups and stage cards genuinely partition their regions ---

def test_queue_groups_and_stage_cards_partition_the_three_regions(tmp_path):
    runs_root = str(tmp_path / "runs")
    _two_row_fixture(runs_root)

    body = review.render_body(runs_root, selected=(_TARGET, _HOST))
    tree = _parse(body)

    queue_region = _find_one(tree.nodes, tag="details", cls="queue")
    evidence_region = _find_one(tree.nodes, tag="div", cls="evidence")

    groups = _find_all(tree.nodes, cls="grp")
    assert groups, "expected at least one queue group in this fixture"
    for group in groups:
        assert _is_descendant(group, queue_region), "every queue group must live inside the queue region"

    stages = _find_all(tree.nodes, tag="details", cls="stage")
    assert len(stages) == 6, "the panel always renders six pipeline stages"
    for stage in stages:
        assert _is_descendant(stage, evidence_region), "every stage card must live inside the evidence region"


# --- AC3: collapsed, the queue still shows both totals; no script anywhere -

def test_collapsed_queue_totals_are_in_the_always_visible_summary_no_script(tmp_path):
    runs_root = str(tmp_path / "runs")
    _two_row_fixture(runs_root)

    body = review.render_body(runs_root)

    assert "<script" not in body.lower(), "the collapse must be native <details>, never scripted"
    assert not re.search(r"\bon[a-zA-Z]+\s*=", body), "no inline event-handler attribute anywhere"

    tree = _parse(body)
    queue_region = _find_one(tree.nodes, tag="details", cls="queue")
    assert queue_region.parent is not None
    summary = _find_one(tree.nodes, tag="summary", cls="rh")
    assert summary.parent is queue_region, "the summary IS the queue's toggle - the totals must live there"

    # <summary> renders regardless of the <details>' open/closed state - the
    # collapse hides `.rb`, never the summary - so both totals appearing
    # here is exactly "still legible when collapsed".
    text = _text_content(summary)
    assert re.search(r"(?<!\d)1[\w -]*verify", text), text
    assert re.search(r"(?<!\d)1[\w -]*resolve", text), text


# --- AC4 / AC5: the stylesheet itself, read off a real running server -----

def _running_server(db_path):
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _fetch_style(db_path):
    load.load_snapshot(FIXTURE_DIR, db_path)
    srv = _running_server(db_path)
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
    start = body.index("<style>") + len("<style>")
    end = body.index("</style>")
    return body[start:end]


def test_every_var_reference_in_the_stylesheet_is_defined_in_the_bare_root(tmp_path):
    css = _fetch_style(str(tmp_path / "census.sqlite"))

    root_start = css.index(":root{")
    root_end = css.index("}", root_start)
    base_tokens = set(re.findall(r"--([a-zA-Z0-9_-]+)\s*:", css[root_start:root_end]))
    assert base_tokens, "no tokens found in the bare :root block"

    referenced = set(re.findall(r"var\(--([a-zA-Z0-9_-]+)\)", css))
    assert referenced, "no var() reference found in the stylesheet at all"

    undefined = referenced - base_tokens
    assert not undefined, f"used via var() but not defined on the bare :root: {sorted(undefined)}"


def test_no_colour_literal_declared_outside_the_token_definition_blocks(tmp_path):
    css = _fetch_style(str(tmp_path / "census.sqlite"))

    root_start = css.index(":root{")
    root_end = css.index("}", root_start) + 1

    media_marker = css.index("@media (prefers-color-scheme:dark)")
    media_brace = css.index(":root:not(", media_marker)
    media_brace = css.index("{", media_brace)
    media_end = css.index("}}", media_brace) + 2

    theme_marker = css.index(':root[data-theme="dark"]')
    theme_brace = css.index("{", theme_marker)
    theme_end = css.index("}", theme_brace) + 1

    spans = sorted([(root_start, root_end), (media_marker, media_end), (theme_marker, theme_end)])
    remainder_parts = []
    cursor = 0
    for start, end in spans:
        remainder_parts.append(css[cursor:start])
        cursor = end
    remainder_parts.append(css[cursor:])
    remainder = "".join(remainder_parts)

    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", remainder), "hex colour literal outside the token definitions"
    assert not re.search(r"\brgba?\(", remainder), "rgb()/rgba() literal outside the token definitions"
    assert not re.search(r"\bhsla?\(", remainder), "hsl()/hsla() literal outside the token definitions"
