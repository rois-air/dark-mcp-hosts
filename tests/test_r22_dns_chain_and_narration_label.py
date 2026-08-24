"""R22: the DNS chain is rendered, and narration is labelled everywhere it
appears.

Two prior gaps, both on the target panel (R05):
- The per-host DNS chain lives on each capture's `dns` object, which the
  panel never read at all - a rendered panel for a real takeoverable target
  carried no mention of a CNAME.
- Stage 6's joined output row inlines the candidate's `llm` sub-object with
  every deterministic field, so an LLM-sourced value could render with no
  narration label anywhere near it - the one place on the panel that could
  read as "the reason for a verdict" rather than "narration about one".

Fully offline: every run directory is built fresh under tmp_path.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

_TARGET = "mcp.example-relay-node.com:443"
_HOST = "mcp.example-relay-node.com"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def _extract_stage_block(body, stage_name):
    """Same structural extraction as test_analysis_review_panel.py's helper
    - located by counting <details>/</details> nesting from the matching
    heading, never by a page-wide substring search."""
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


def _capture_with_dns(dns, path="/mcp"):
    return {
        "target_id": _TARGET, "host": _HOST, "path": path, "probe_mode": None,
        "method": "LEGACY", "layer_reached": "http", "http_status": 404,
        "headers": {}, "body_snippet": "", "tier": None,
        "dns": dns, "observed_at": "2026-08-22T00:00:00Z",
    }


def _verdict_row():
    return {
        "target_id": _TARGET, "host": _HOST, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": _HOST, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": True, "method": "PROVIDER_FINGERPRINT",
                    "platform": None, "confidence": "medium", "review": False},
    }


# --- AC1: a two-hop CNAME chain and its final status render, attributed to
#          the capture's own host -----------------------------------------

def test_two_hop_chain_and_final_status_render_attributed_to_host(tmp_path):
    run_dir = str(tmp_path)
    dns = {
        "status": "NXDOMAIN",
        "cname_chain": ["hop1.example-relay-node.com", "hop2.example-tenant-slot.net"],
        "a": [], "aaaa": [],
    }
    _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), [_capture_with_dns(dns)])
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), [_verdict_row()])

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Captures")

    # Attributed to the host the chain was resolved for.
    assert f'<code>{_HOST}</code>' in block
    # Both hops, in order, and the final status - not just the status alone.
    assert "hop1.example-relay-node.com" in block
    assert "hop2.example-tenant-slot.net" in block
    assert block.index("hop1.example-relay-node.com") < block.index("hop2.example-tenant-slot.net")
    assert "NXDOMAIN" in block


def test_chain_also_surfaces_in_the_classify_stage(tmp_path):
    run_dir = str(tmp_path)
    dns = {
        "status": "NXDOMAIN",
        "cname_chain": ["hop1.example-relay-node.com", "hop2.example-tenant-slot.net"],
        "a": [], "aaaa": [],
    }
    _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), [_capture_with_dns(dns)])
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), [_verdict_row()])
    _write_json(os.path.join(run_dir, pr.STATE_FILE), [{
        "target_id": _TARGET, "host": _HOST, "resolution_status": "DANGLING_CNAME",
        "mcp_state": "NOT_MCP_UNVERIFIED", "liveness": "NOT_LIVE",
    }])

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Classify")

    assert "hop1.example-relay-node.com" in block
    assert "hop2.example-tenant-slot.net" in block
    assert "NXDOMAIN" in block
    # Labelled as derived from stage 2, never mistaken for a 03_state.json field.
    assert "derived from stage 2 captures" in block


# --- AC2: every rendered LLM-sourced field in the joined row sits inside a
#          block carrying the narration label -------------------------------

def _write_candidate_with_llm(run_dir, one_line_verdict):
    doc = {"header": {}, "candidates": [{
        "target": _TARGET, "contradictions": [],
        "llm": {"is_plausibly_mcp": True, "priority": "high",
                "one_line_verdict": one_line_verdict},
    }]}
    _write_json(os.path.join(run_dir, "out", "candidates.json"), doc)


def test_llm_field_in_joined_row_sits_inside_the_narration_label(tmp_path):
    run_dir = str(tmp_path)
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), [_verdict_row()])
    sentinel = "looks like a real mcp server - unique-marker-8271"
    _write_candidate_with_llm(run_dir, sentinel)

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Output row")

    assert sentinel in block
    label_idx = block.index("Narration only. Never a reason for a verdict.")
    sentinel_idx = block.index(sentinel)
    # The LLM-sourced text must sit AFTER (inside) the narration-labelled div,
    # never ahead of it in the deterministic part of the same block.
    assert label_idx < sentinel_idx
    # Negative case pinned directly: nothing before the label mentions it.
    assert sentinel not in block[:label_idx]


def test_no_llm_field_means_no_narration_block_in_joined_row(tmp_path):
    run_dir = str(tmp_path)
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), [_verdict_row()])
    _write_json(os.path.join(run_dir, "out", "candidates.json"),
                {"header": {}, "candidates": [{"target": _TARGET, "contradictions": [],
                                                "llm": None}]})

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Output row")

    assert "Narration only" not in block
