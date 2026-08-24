"""R29: whether a row gets the not-adjudicable treatment must be decided by
that row's own host, never by whether every other row in its group also
carries a null host.

Offline: everything is built fresh under `tmp_path`, no host/resolver/claude
is ever touched.
"""
import json
import os

from analysis import review


def _verdict_row(target_id, host, resolution_status, method, platform, confidence,
                  takeoverable=False, review_flag=False):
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


def _host_null_row(target_id, rdap_status="INCONCLUSIVE"):
    """The exact shape s4_takeover.py writes for a DEAD_A_RECORD target with
    no dark hostname to judge - see test_analysis_review.py's identical
    fixture, duplicated here rather than cross-imported across test files."""
    return {
        "target_id": target_id,
        "host": None,
        "resolution_status": "DEAD_A_RECORD",
        "rdap_status": rdap_status,
        "judged_host": None,
        "provenance": None,
        "checked_at": "2026-08-24T00:00:00Z",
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


def _extract_group_block(body, label_prefix):
    """The `<div class="grp">...</div>` block whose header starts with
    `label_prefix`, located structurally by counting div open/close tags -
    identical to test_analysis_review.py's helper."""
    marker = f'<span>{label_prefix}'
    hd_start = body.index(marker)
    start = body.rindex('<div class="grp">', 0, hd_start)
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


def _mixed_group_rows():
    # Both rows share group_key == (platform=None, resolution_status=
    # "DEAD_A_RECORD", method="NONE", confidence="low") - the null-host row
    # via _host_null_row's fixed shape, the host-carrying row by deliberately
    # matching that same shape (a real host-carrying row is never DEAD_A_
    # RECORD in production, but group_key never looks at resolution_status
    # meaning, only its value, so this is the one construction that proves
    # the group-level all-null check would otherwise swallow the null row).
    null_row = _host_null_row("stalled.example.org:443")
    host_row = _verdict_row(
        "stalled2.example.org:443", "old.stalled2.example.org", "DEAD_A_RECORD",
        "NONE", None, "low", review_flag=True,
    )
    return [null_row, host_row]


def test_mixed_group_keeps_both_treatments(tmp_path):
    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-24-mixed-group-run", _mixed_group_rows())

    body = review.render_body(runs_root)
    block = _extract_group_block(body, "No dark name")

    # The null-host row still reads as unadjudicated, in the SAME group
    # block as the host-carrying row - never split into a separate group,
    # since both share one group_key.
    assert "stalled.example.org:443" in block
    assert "unadjudicated by construction" in block
    assert "nothing has been asked about this pair" in block.lower()

    # The host-carrying row in the same block renders as an ordinary,
    # navigable row - its own host is visible, and it carries none of the
    # null-host wording.
    assert "old.stalled2.example.org" in block
    host_li_start = block.index("old.stalled2.example.org")
    # the host-carrying row's own <li> must not also carry the null-host note
    li_start = block.rindex("<li>", 0, host_li_start)
    li_end = block.index("</li>", host_li_start) + len("</li>")
    host_li = block[li_start:li_end]
    assert "unadjudicated" not in host_li
    assert "nothing has been asked" not in host_li.lower()


def test_mixed_group_null_row_treatment_is_not_decided_by_group_uniformity(tmp_path):
    """Negative case pinning the defect: a helper that mirrors the OLD,
    broken decision rule (group-wide `is_host_null`, true only when EVERY
    row in the group has a null host) must find this row does NOT get the
    all-null-only body - proving today's fix cannot be the group-level
    check regressing back in."""
    rows = _mixed_group_rows()
    groups = review.build_groups(rows)
    assert len(groups) == 1
    group = groups[0]
    # this group is mixed - the old, broken rule would treat it exactly like
    # an ordinary host-carrying group and drop the null-host wording entirely
    assert group["is_host_null"] is False

    runs_root = str(tmp_path / "runs")
    _write_run(runs_root, "2026-08-24-mixed-group-negative-run", rows)
    body = review.render_body(runs_root)
    block = _extract_group_block(body, "No dark name")

    # Pins the fix: the null-host row's wording survives even though
    # group["is_host_null"] is False (the exact condition the old code used
    # to skip it).
    assert "unadjudicated by construction" in block
