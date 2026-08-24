"""R16: the judge's inputs block re-derives with the judge's own rule, on
the judged host.

Review finding F02. `analysis.review` used to define its own capture
selection (highest layer_reached wins) and its own mcp_seen (tier=="high"
alone), read across the WHOLE target rather than the judged host. Both are
now IMPORTED from darkhosts.stages.s4_takeover.select_capture / mcp_seen -
stage 4's own pure rules (usable status, then GET, then root path; tier=="high"
OR a raw '"jsonrpc"' key in the body) - so the console can never drift from
what stage 4's own confirmation lane (always a GET to a host's root path) is
faithful to.

Fully offline: every run directory is built fresh under tmp_path.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review
from darkhosts.stages import s4_takeover

_TARGET = "mcp.example-stand-in.com:443"
_HOST_A = "mcp.example-stand-in.com"
_HOST_B = "other.example-stand-in.com"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def _capture(host, method, path, http_status, body_snippet="", tier=None):
    return {
        "target_id": _TARGET, "host": host, "path": path, "method": method,
        "layer_reached": "http", "http_status": http_status,
        "headers": {"server": "nginx"}, "body_snippet": body_snippet, "tier": tier,
        "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z",
    }


def _verdict_row(host=_HOST_A, platform=None, takeoverable=False, confidence="low",
                  method="NONE"):
    return {
        "target_id": _TARGET, "host": host, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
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


def _extract_stage_block(body, stage_name):
    marker = f'<span class="name">{stage_name}</span>'
    name_idx = body.index(marker)
    start = body.rindex('<details class="stage"', 0, name_idx)
    pos = start
    depth = 0
    while True:
        next_open = body.find("<details", pos)
        next_close = body.find("</details>", pos)
        if next_close == -1:
            raise AssertionError("unbalanced <details> nesting in rendered panel")
        if next_open != -1 and next_open < next_close:
            depth += 1
            pos = next_open + len("<details")
        else:
            depth -= 1
            pos = next_close + len("</details>")
            if depth == 0:
                return body[start:pos]


# --- AC1 / AC2: usable-GET-at-root beats a refused response, a usable POST
# at root, and a usable GET off-root - and the refused capture is FIRST in
# file order, so a "first http-layer capture in file order" rule would pick
# it instead. ------------------------------------------------------------

def _four_capture_fixture():
    # File order deliberately puts the refused one first: the old
    # layer-only rule (any http-layer capture, first in file order) would
    # select THIS one, not the correct answer.
    # 405/501/502/503/504 are transport-level refusals (a method rejection,
    # a dead gateway) that say nothing about the host - not 403/404, which
    # are real application responses and must stay usable.
    refused = _capture(_HOST_A, "GET", "/", 503)
    usable_get_root = _capture(_HOST_A, "GET", "/", 200, body_snippet="root GET body")
    usable_post_root = _capture(_HOST_A, "POST", "/", 200, body_snippet="root POST body")
    usable_get_nonroot = _capture(_HOST_A, "GET", "/mcp", 200, body_snippet="non-root GET body")
    return [refused, usable_get_root, usable_post_root, usable_get_nonroot]


def test_selects_usable_get_at_root_over_refused_post_and_offroot(tmp_path):
    captures = _four_capture_fixture()
    run_dir = _build_run(tmp_path, captures=captures, verdicts=[_verdict_row()])

    body = review.render_target_panel(run_dir, _TARGET, _HOST_A)
    block = _extract_stage_block(body, "Takeover judge")

    # The selected capture's own body (root GET) is what identifies it,
    # never its position in the file.
    assert "capture selected" in block
    assert "usable status, GET, root path" in block  # its rank
    # runner-up must be named too - the requirement asks for the rank AND
    # the runner-up it beat, never just a bare pick.
    assert "runner-up" in block


def test_selection_would_fail_under_the_old_first_http_layer_in_file_order_rule(tmp_path):
    # Direct proof against the pure function, independent of rendering: the
    # first capture in file order that reached layer_reached=="http" is the
    # refused one - selecting it is exactly the regression this story fixes.
    captures = _four_capture_fixture()
    selected, rank, runner_up = s4_takeover.select_capture(captures)

    first_http_in_file_order = next(c for c in captures if c["layer_reached"] == "http")
    assert first_http_in_file_order["http_status"] == 503  # the refused one, first in file order

    assert selected["method"] == "GET"
    assert selected["path"] == "/"
    assert selected["http_status"] == 200
    assert selected is not first_http_in_file_order
    assert rank == (True, True, True)
    assert runner_up is not None


# --- AC3: mcp_seen from a raw '"jsonrpc"' body key, tier absent -----------

def test_mcp_seen_true_from_jsonrpc_body_key_with_no_tier(tmp_path):
    captures = [_capture(_HOST_A, "POST", "/mcp", 200,
                          body_snippet='{"jsonrpc": "2.0", "id": 1, "result": {}}',
                          tier=None)]
    run_dir = _build_run(tmp_path, captures=captures, verdicts=[_verdict_row()])

    body = review.render_target_panel(run_dir, _TARGET, _HOST_A)
    block = _extract_stage_block(body, "Takeover judge")

    assert "mcp_seen" in block
    assert "<b>true</b>" in block  # must fail if computed from tier alone


def test_mcp_seen_pure_function_matches_the_jsonrpc_rule_directly():
    # Direct proof against the pure function: tier is None on every capture,
    # so a tier-alone rule returns False here.
    captures = [_capture(_HOST_A, "GET", "/mcp", 200,
                         body_snippet='{"jsonrpc": "2.0", "error": {"code": -32601}}',
                         tier=None)]
    assert all(c.get("tier") != "high" for c in captures)
    assert s4_takeover.mcp_seen(captures) is True


# --- AC4: per-host filtering - host B's evidence must not leak into host A -

def test_mcp_seen_for_one_host_is_unaffected_by_a_sibling_hosts_captures(tmp_path):
    host_a_captures = [_capture(_HOST_A, "GET", "/", 200, body_snippet="plain page", tier=None)]
    host_b_captures = [_capture(_HOST_B, "POST", "/mcp", 200,
                                body_snippet='{"jsonrpc": "2.0", "result": {}}', tier="high")]
    run_dir = _build_run(
        tmp_path, captures=host_a_captures + host_b_captures,
        verdicts=[_verdict_row(host=_HOST_A), _verdict_row(host=_HOST_B)],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST_A)
    block = _extract_stage_block(body, "Takeover judge")

    # Fails if captures are read target-grain: host B alone carries
    # high-tier + jsonrpc evidence, which must never surface on host A's row.
    assert "<b>false</b>" in block
    assert "<b>true</b>" not in block


def test_mcp_seen_for_the_other_host_still_sees_its_own_evidence(tmp_path):
    host_a_captures = [_capture(_HOST_A, "GET", "/", 200, body_snippet="plain page", tier=None)]
    host_b_captures = [_capture(_HOST_B, "POST", "/mcp", 200,
                                body_snippet='{"jsonrpc": "2.0", "result": {}}', tier="high")]
    run_dir = _build_run(
        tmp_path, captures=host_a_captures + host_b_captures,
        verdicts=[_verdict_row(host=_HOST_A), _verdict_row(host=_HOST_B)],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST_B)
    block = _extract_stage_block(body, "Takeover judge")
    assert "<b>true</b>" in block


# --- AC5: the console's selection/mcp_seen ARE stage 4's own objects -------

def test_console_imports_stage4s_own_selection_and_mcp_seen_functions():
    assert review._select_capture is s4_takeover.select_capture
    assert review._mcp_seen is s4_takeover.mcp_seen
