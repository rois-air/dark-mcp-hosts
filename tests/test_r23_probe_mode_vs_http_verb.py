"""R23: the probe ladder mode and the HTTP verb are two different fields.

Review finding F12. 02_captures.jsonl's raw `method` field mixes s2_probe.py's
own ladder-mode sentinel ("MODERN") with real HTTP verbs ("GET"/"POST" - the
legacy ladder's own step names). The old code renamed the whole field to
`probe_mode` unconditionally, so a verb landed under a name/column that says
"probe mode", and the real HTTP method was never reported at all.

Fully offline: every run directory is built fresh under tmp_path.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

_TARGET = "mcp.example-stand-in.com:443"
_HOST = "mcp.example-stand-in.com"


def _write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def _capture(method, path, http_status=200):
    return {
        "target_id": _TARGET, "host": _HOST, "path": path, "method": method,
        "layer_reached": "http", "http_status": http_status,
        "headers": {"server": "nginx"}, "body_snippet": "", "tier": None,
        "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z",
    }


def _three_capture_fixture():
    # one ladder-mode value, one GET, one POST - the mix the old fixture
    # (a single MODERN-only row) could never expose.
    return [
        _capture("MODERN", "/discover"),
        _capture("GET", "/mcp"),
        _capture("POST", "/mcp"),
    ]


def _build_run(run_dir, captures):
    run_dir = str(run_dir)
    _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), captures)
    return run_dir


# --- AC1: reader and panel distinguish the ladder mode from the verb, both
# visible --------------------------------------------------------------

def test_reader_splits_ladder_mode_from_http_verb(tmp_path):
    run_dir = _build_run(tmp_path, _three_capture_fixture())
    got = pr.read_captures(run_dir, _TARGET)
    by_path = {row["path"]: row for row in got}

    modern_row = by_path["/discover"]
    assert modern_row["probe_mode"] == "MODERN"
    assert "http_method" not in modern_row
    assert "method" not in modern_row

    # two rows share path "/mcp" (GET and POST) - index by verb instead.
    by_verb = {row.get("http_method"): row for row in got if "http_method" in row}
    assert set(by_verb) == {"GET", "POST"}
    for verb, row in by_verb.items():
        assert row["http_method"] == verb
        assert "probe_mode" not in row
        assert "method" not in row


def test_panel_captures_table_shows_a_verb_column_and_a_ladder_mode_column(tmp_path):
    run_dir = _build_run(tmp_path, _three_capture_fixture())
    panel = review.render_target_panel(run_dir, _TARGET, _HOST)

    assert "<th>verb</th>" in panel
    assert "<th>ladder mode</th>" in panel
    # the ladder-mode value renders somewhere, and so does each verb
    assert "<td><code>MODERN</code></td>" in panel
    assert "<td><code>GET</code></td>" in panel
    assert "<td><code>POST</code></td>" in panel


# --- AC2 (negative): a verb must never be reported under a name/column that
# says "probe mode" ------------------------------------------------------

def test_a_verb_is_never_reported_under_the_probe_mode_field(tmp_path):
    run_dir = _build_run(tmp_path, _three_capture_fixture())
    got = pr.read_captures(run_dir, _TARGET)
    for row in got:
        if row.get("probe_mode") is not None:
            assert row["probe_mode"] not in ("GET", "POST"), (
                "an HTTP verb landed under probe_mode: %r" % row
            )


def test_neither_verb_appears_in_the_ladder_mode_column_of_the_rendered_panel(tmp_path):
    run_dir = _build_run(tmp_path, _three_capture_fixture())
    panel = review.render_target_panel(run_dir, _TARGET, _HOST)

    ladder_col_idx = panel.index("<th>ladder mode</th>")
    verb_col_idx = panel.index("<th>verb</th>")
    assert verb_col_idx < ladder_col_idx  # verb is its own, earlier column

    # The summary table's rows: <td>verb</td><td>ladder</td> per row, in
    # that column order - a verb cell must be immediately followed by an
    # EMPTY ladder-mode cell for the GET/POST rows, never by the verb again.
    table_start = panel.index("<table><tr><th>verb</th>")
    table_end = panel.index("</table>", table_start)
    table_html = panel[table_start:table_end]
    assert '<td><code>GET</code></td><td><code></code></td>' in table_html
    assert '<td><code>POST</code></td><td><code></code></td>' in table_html
    # the MODERN row: empty verb cell, then the ladder-mode value
    assert '<td><code></code></td><td><code>MODERN</code></td>' in table_html
