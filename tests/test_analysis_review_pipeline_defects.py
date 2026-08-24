"""R08: contradictions and cross-port disagreement are pipeline defects, not
findings - impossible to miss, and they disable the decision.

Fully offline: every run directory is built fresh under tmp_path, matching
R05/R07's own test style. `review.render_body` is driven directly rather
than over HTTP, same as the R07 decision-bar tests.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

_HOST = "mcp.example-stand-in.com"
_TARGET = f"{_HOST}:443"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _verdict_row(target_id=_TARGET, host=_HOST, resolution_status="DANGLING_CNAME",
                  rdap_status="NOT_APPLICABLE", confidence="low", review_flag=False,
                  checked_at="2026-08-22T00:00:00Z"):
    return {
        "target_id": target_id, "host": host, "resolution_status": resolution_status,
        "rdap_status": rdap_status, "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": checked_at,
        "verdict": {"takeoverable": False, "method": "NONE", "platform": None,
                    "confidence": confidence, "review": review_flag},
    }


def _write_run(runs_root, verdicts, run_id="run1"):
    run_dir = os.path.join(str(runs_root), run_id)
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    return run_dir


def _write_candidates(run_dir, target_id, contradictions):
    doc = {"candidates": [{"target": target_id, "contradictions": contradictions}]}
    _write_json(os.path.join(str(run_dir), "out", "candidates.json"), doc)


def _extract_deck(body):
    start = body.index('<div class="deck">')
    end = body.index("</div></div>", start) + len("</div></div>")
    return body[start:end]


def _decision_controls_disabled(deck):
    import re
    tags = re.findall(r"<(?:input|textarea|button)[^>]*>", deck)
    interactive = [t for t in tags if 'type="hidden"' not in t]
    assert interactive, deck
    return all("disabled" in t for t in interactive)


# --- AC1: a contradiction code renders above stage 1 and disables the deck -

def test_contradiction_code_renders_before_stage_one_and_disables_decision(tmp_path):
    run_dir = _write_run(tmp_path, [_verdict_row()])
    _write_candidates(run_dir, _TARGET, ["takeoverable_and_review"])

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))

    contradiction_idx = body.index("Pipeline defect, not a review question")
    stage_one_idx = body.index('<span class="name">Seed</span>')
    assert contradiction_idx < stage_one_idx
    assert "takeoverable_and_review" in body

    deck = _extract_deck(body)
    assert _decision_controls_disabled(deck)


def test_sibling_without_the_code_leaves_decision_available(tmp_path):
    run_dir = _write_run(tmp_path, [_verdict_row()])
    _write_candidates(run_dir, _TARGET, [])

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))
    assert "Pipeline defect, not a review question" not in body

    deck = _extract_deck(body)
    assert not _decision_controls_disabled(deck)


# --- AC2: an absent contradictions column reads unknown, never zero/none/clean

def test_absent_contradictions_column_reads_unknown_never_zero_none_or_clean(tmp_path):
    run_dir = _write_run(tmp_path, [_verdict_row()])
    # No candidates.json written at all - a run predating the column.

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))

    start = body.index('<div class="caveat danger"><b>Contradictions: unknown')
    end = body.index("</div>", start) + len("</div>")
    block = body[start:end]

    assert "unknown" in block.lower()
    for forbidden in ("zero", "none", "clean"):
        assert forbidden not in block.lower(), (forbidden, block)


# --- AC3: two rows for one host disagreeing on confidence/review ----------

def test_cross_port_disagreement_renders_names_both_values_and_disables_decision(tmp_path):
    other_target = f"{_HOST}:8443"
    run_dir = _write_run(tmp_path, [
        _verdict_row(target_id=_TARGET, confidence="low", review_flag=False),
        _verdict_row(target_id=other_target, confidence="high", review_flag=True),
    ])

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))

    assert "Cross-port disagreement" in body
    assert _TARGET in body and other_target in body
    assert "low" in body and "high" in body

    deck = _extract_deck(body)
    assert _decision_controls_disabled(deck)


def test_identical_rows_on_two_ports_render_no_disagreement_and_leave_decision_available(tmp_path):
    other_target = f"{_HOST}:8443"
    _write_run(tmp_path, [
        _verdict_row(target_id=_TARGET),
        _verdict_row(target_id=other_target),
    ])

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))
    assert "Cross-port disagreement" not in body

    deck = _extract_deck(body)
    assert not _decision_controls_disabled(deck)


# --- AC4: INCONCLUSIVE vs NOT_APPLICABLE rdap_status is not a disagreement -

def test_inconclusive_against_not_applicable_rdap_status_is_not_a_disagreement(tmp_path):
    other_target = f"{_HOST}:8443"
    _write_run(tmp_path, [
        _verdict_row(target_id=_TARGET, rdap_status="NOT_APPLICABLE"),
        _verdict_row(target_id=other_target, rdap_status="INCONCLUSIVE"),
    ])

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))
    assert "Cross-port disagreement" not in body

    deck = _extract_deck(body)
    assert not _decision_controls_disabled(deck)


# --- AC5: per-port evidence stays per-port, never collapsed ----------------

def test_disagreement_block_shows_both_ports_evidence_attributed_by_target_id(tmp_path):
    other_target = f"{_HOST}:8443"
    run_dir = _write_run(tmp_path, [
        _verdict_row(target_id=_TARGET, confidence="low"),
        _verdict_row(target_id=other_target, confidence="high"),
    ])
    def _write_jsonl(path, rows):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")

    _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), [
        {"target_id": _TARGET, "host": _HOST, "path": "/", "method": "LEGACY",
         "layer_reached": "http", "http_status": 200, "headers": {}, "body_snippet": "",
         "tier": None, "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z"},
        {"target_id": other_target, "host": _HOST, "path": "/", "method": "LEGACY",
         "layer_reached": "dns", "http_status": None, "headers": {}, "body_snippet": "",
         "tier": None, "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z"},
    ])

    body = review.render_body(str(tmp_path), selected=(_TARGET, _HOST))

    start = body.index('<div class="caveat danger"><b>Cross-port disagreement')
    end = body.index("</div></div>", start) + len("</div></div>")
    block = body[start:end]

    a_idx = block.index(_TARGET, block.index('<div class="port">'))
    b_idx = block.index(other_target, a_idx + len(_TARGET))
    a_block = block[a_idx:b_idx]
    b_block = block[b_idx:]

    assert "http" in a_block
    assert "dns" in b_block
