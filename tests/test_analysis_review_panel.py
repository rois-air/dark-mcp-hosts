"""R05: the target panel - six stages in pipeline order, with the judge's
INPUTS and not only its verdict.

Fully offline: every run directory is built fresh under tmp_path, and
platforms_db is always passed explicitly where the story cares about its
fields, never the real darkhosts/platforms.json, so no test depends on that
file's current contents.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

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


def _capture(path, layer_reached="http", http_status=200, body_snippet="", tier=None):
    return {
        "target_id": _TARGET, "host": _HOST, "path": path, "probe_mode": None,
        "method": "LEGACY", "layer_reached": layer_reached, "http_status": http_status,
        "headers": {"server": "nginx"}, "body_snippet": body_snippet, "tier": tier,
        "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z",
    }


def _verdict_row(host=_HOST, platform="Azure App Service", takeoverable=True,
                  confidence="medium", method="PROVIDER_FINGERPRINT"):
    return {
        "target_id": _TARGET, "host": host, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": takeoverable, "method": method, "platform": platform,
                    "confidence": confidence, "review": False},
    }


def _build_run(run_dir, captures=None, verdicts=None, llm=None):
    run_dir = str(run_dir)
    if captures is not None:
        _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), captures)
    if verdicts is not None:
        _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    if llm is not None:
        _write_json(os.path.join(run_dir, pr.LLM_FILE), llm)
    return run_dir


def _extract_stage_block(body, stage_name):
    """The `<details class="stage">...</details>` block for one named stage,
    located structurally by counting <details>/</details> tags from the
    matching heading - never by a page-wide substring search, since e.g.
    "not recorded" or platform values could otherwise leak from a sibling
    stage's text into an assertion about this one."""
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


# --- AC1: six headings in pipeline order, stage 4 the only one expanded ----

def test_six_stages_in_order_and_only_stage_four_expanded(tmp_path):
    run_dir = _build_run(tmp_path, verdicts=[_verdict_row()])

    body = review.render_target_panel(run_dir, _TARGET, _HOST)

    names = [m.split("</span>")[0] for m in body.split('<span class="name">')[1:]]
    assert names == ["Seed", "Captures", "Classify", "Takeover judge",
                      "LLM narration", "Output row"]

    for name in names:
        block_start = body.index(f'<span class="name">{name}</span>')
        details_start = body.rindex('<details class="stage"', 0, block_start)
        opening_tag = body[details_start:body.index(">", details_start) + 1]
        is_open = "open" in opening_tag
        assert is_open == (name == "Takeover judge"), (name, opening_tag)


# --- AC2: mcp_seen re-derived from captures and labelled as derived --------

def test_mcp_seen_true_and_labelled_when_a_capture_has_high_tier(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", tier="high")],
        verdicts=[_verdict_row(platform=None)],
    )
    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert "<b>true</b>" in block
    assert "derived by the console, not emitted by stage 4" in block


def test_mcp_seen_false_and_labelled_when_no_capture_has_high_tier(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", tier=None), _capture("/sse", tier="low")],
        verdicts=[_verdict_row(platform=None)],
    )
    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert "<b>false</b>" in block
    assert "derived by the console, not emitted by stage 4" in block


# --- AC3: no branch-name field; an explanation for its absence is present --

def test_no_branch_field_but_an_explanation_is_present(tmp_path):
    run_dir = _build_run(tmp_path, verdicts=[_verdict_row(platform=None)])
    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert 'class="k">branch' not in block.lower()
    assert "not recorded by stage 4" in block


# --- AC4: llm null -> "did not run", never rendered above stage 4 ---------

def test_llm_absent_states_stage_did_not_run_and_sits_after_stage_four(tmp_path):
    run_dir = _build_run(tmp_path, verdicts=[_verdict_row(platform=None)])  # no 05_llm.json
    assert pr.read_llm(run_dir, _TARGET) == pr.UNKNOWN

    body = review.render_target_panel(run_dir, _TARGET, _HOST)

    assert "did not run" in body
    assert body.index('<span class="name">Takeover judge</span>') < body.index("did not run")

    block = _extract_stage_block(body, "LLM narration")
    assert "did not run" in block


# --- AC5: platforms.json fields rendered generically, from the injected DB -

def test_platform_fields_come_from_the_injected_platforms_db(tmp_path):
    fixture_platform = {
        "platform": "Azure App Service",
        "zone": "azurewebsites.net",
        "mechanism": {"dangling_cname": True, "tenant_slot": True},
        "confirmation": "body_fingerprint",
        "body_fingerprint": "Error 404 - Web app not found",
        "body_confirms_tenant_slot": True,
        "host_shape_exception": None,
    }
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", body_snippet="...Error 404 - Web app not found...")],
        verdicts=[_verdict_row(platform="Azure App Service")],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST, platforms_db=[fixture_platform])
    block = _extract_stage_block(body, "Takeover judge")

    assert "azurewebsites.net" in block  # zone, read from the fixture DB
    assert "mechanism: dangling_cname" in block
    assert "mechanism: tenant_slot" in block
    assert "confirmation" in block and "body_fingerprint" in block
    # F17: "matched" alone is a substring of "not matched" too, so it can
    # never fail regardless of which verdict actually rendered - assert the
    # exact phrase and the absence of its negation instead.
    assert "Error 404 - Web app not found - matched" in block
    assert "Error 404 - Web app not found - not matched" not in block
    assert "body_confirms_tenant_slot" in block
    assert "host_shape_exception" in block


def test_platform_fields_body_fingerprint_not_matched_when_absent_from_body(tmp_path):
    # F17 AC1: the "matched" assertion above only ever exercises a body that
    # DOES contain the fingerprint, so an inverted match/no-match verdict
    # would stay green. This is the distinguishable negative case: a body
    # that does NOT contain the fingerprint must render "not matched".
    fixture_platform = {
        "platform": "Azure App Service",
        "zone": "azurewebsites.net",
        "confirmation": "body_fingerprint",
        "body_fingerprint": "Error 404 - Web app not found",
    }
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", body_snippet="...completely unrelated body...")],
        verdicts=[_verdict_row(platform="Azure App Service")],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST, platforms_db=[fixture_platform])
    block = _extract_stage_block(body, "Takeover judge")

    assert "Error 404 - Web app not found - not matched" in block
    assert "Error 404 - Web app not found - matched" not in block


def test_platform_row_absent_when_no_entry_in_the_injected_db_matches(tmp_path):
    run_dir = _build_run(tmp_path, verdicts=[_verdict_row(platform="Nonexistent Platform")])
    body = review.render_target_panel(run_dir, _TARGET, _HOST, platforms_db=[])
    block = _extract_stage_block(body, "Takeover judge")
    assert "No platforms.json row matched" in block


# --- host=None (R04's unadjudicated rows) must still resolve a panel -------

def test_host_null_verdict_row_is_selected_by_host_none(tmp_path):
    row = _verdict_row(host=None, platform=None, takeoverable=False, confidence="low",
                        method="NONE")
    row["resolution_status"] = "DEAD_A_RECORD"
    run_dir = _build_run(tmp_path, verdicts=[row])

    body = review.render_target_panel(run_dir, _TARGET, None)
    block = _extract_stage_block(body, "Takeover judge")
    assert "DEAD_A_RECORD" in block
    assert "Stage 4 never judged" not in block
