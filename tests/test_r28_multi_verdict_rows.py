"""R28: a target that owns two 04_verdicts.json rows (one per dark host it
owns) must not silently become one. pipeline_reader.read_target's one-call
entry point returns every row, and review.render_target_panel - which
selects one row by the host under review - must still say the other row
exists rather than dropping it.

Fully offline: every run directory is built fresh under tmp_path.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

_TARGET = "mcp-multi.example-stand-in.com:443"
_HOST_A = "a.mcp-multi.example-stand-in.com"
_HOST_B = "b.mcp-multi.example-stand-in.com"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _verdict_row(host, takeoverable):
    return {
        "target_id": _TARGET, "host": host, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": takeoverable, "method": "PROVIDER_FINGERPRINT",
                    "platform": "Azure App Service", "confidence": "medium", "review": False},
    }


def _build_run(run_dir, verdicts):
    run_dir = str(run_dir)
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    return run_dir


# --- AC1: read_target returns every verdict row, not the first -------------

def test_read_target_returns_both_verdict_rows_for_the_same_target(tmp_path):
    run_dir = _build_run(tmp_path, [
        _verdict_row(_HOST_A, takeoverable=True),
        _verdict_row(_HOST_B, takeoverable=False),
    ])

    out = pr.read_target(run_dir, _TARGET)

    hosts = {row["host"] for row in out["verdicts"]}
    assert hosts == {_HOST_A, _HOST_B}, (
        "read_target must not drop all but the first verdict row for a target"
    )


# --- AC2: the panel picks the row for the selected host, and states the other exists

def test_panel_selects_by_host_and_states_the_other_row_exists(tmp_path):
    run_dir = _build_run(tmp_path, [
        _verdict_row(_HOST_A, takeoverable=True),
        _verdict_row(_HOST_B, takeoverable=False),
    ])

    body = review.render_target_panel(run_dir, _TARGET, _HOST_A)

    stage4_start = body.index('<span class="name">Takeover judge</span>')
    stage4_end = body.index("</details>", stage4_start)
    stage4_block = body[stage4_start:stage4_end]
    assert "true" in stage4_block.lower()
    assert _HOST_B in stage4_block, "the other host's verdict row must be named, not dropped"


def test_panel_verdict_shown_belongs_to_the_selected_host_not_the_other(tmp_path):
    run_dir = _build_run(tmp_path, [
        _verdict_row(_HOST_A, takeoverable=True),
        _verdict_row(_HOST_B, takeoverable=False),
    ])

    body_a = review.render_target_panel(run_dir, _TARGET, _HOST_A)
    body_b = review.render_target_panel(run_dir, _TARGET, _HOST_B)

    gist_marker = '<span class="gist">'

    def _stage4_gist(body):
        start = body.index('<span class="name">Takeover judge</span>')
        gist_start = body.index(gist_marker, start) + len(gist_marker)
        gist_end = body.index("</span>", gist_start)
        return body[gist_start:gist_end]

    assert "True" in _stage4_gist(body_a)
    assert "False" in _stage4_gist(body_b)
    assert _stage4_gist(body_a) != _stage4_gist(body_b), (
        "selecting a different host must not render the same target's other host's verdict"
    )


def test_single_verdict_row_target_names_no_other_host(tmp_path):
    run_dir = _build_run(tmp_path, [_verdict_row(_HOST_A, takeoverable=True)])

    body = review.render_target_panel(run_dir, _TARGET, _HOST_A)

    assert "also owns a separate verdict row" not in body
