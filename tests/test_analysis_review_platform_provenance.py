"""R17: the platform row shown is the one the run was judged with, and says
which file it came from.

Finding F01: render_target_panel defaulted platforms_db to this package's
own darkhosts/platforms.json rather than the copy stage 4 actually judged
the run with. The two differ in the real repo (74 entries with tenant-slot
mechanism fields and a body fingerprint for the platform behind the largest
resolve group, vs 73 here with neither) - a reviewer reading the worktree
copy sees "fingerprint tried, no match" for a fingerprint that was never
even available. This file proves the panel now reads a copy living beside
the RUN's own data (`<run_dir>/platforms.json`), states its path and hash,
and renders neither a matched nor a not-matched verdict when that field is
genuinely absent.

Fully offline: every run directory and every platforms.json fixture is
built fresh under tmp_path. No test depends on darkhosts/platforms.json's
current contents, except the "real package copy must not be a silent
fallback" test, which reads it read-only to prove a value it carries never
leaks into a render that has no run-associated database.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

_TARGET = "mcp.example-stand-in.com:443"
_HOST = "mcp.example-stand-in.com"
_PLATFORM = "Azure App Service"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _capture(path, body_snippet=""):
    return {
        "target_id": _TARGET, "host": _HOST, "path": path, "probe_mode": None,
        "method": "LEGACY", "layer_reached": "http", "http_status": 200,
        "headers": {"server": "nginx"}, "body_snippet": body_snippet, "tier": None,
        "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z",
    }


def _verdict_row(platform=_PLATFORM):
    return {
        "target_id": _TARGET, "host": _HOST, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": _HOST, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": True, "method": "PROVIDER_FINGERPRINT",
                    "platform": platform, "confidence": "medium", "review": False},
    }


def _build_run(run_dir, captures=None, verdicts=None, run_platforms_db=None):
    run_dir = str(run_dir)
    if captures is not None:
        with open(_ensure(run_dir, pr.CAPTURES_FILE), "w") as f:
            for row in captures:
                f.write(json.dumps(row) + "\n")
    if verdicts is not None:
        _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    if run_platforms_db is not None:
        _write_json(os.path.join(run_dir, "platforms.json"), run_platforms_db)
    return run_dir


def _ensure(run_dir, filename):
    path = os.path.join(run_dir, filename)
    os.makedirs(run_dir, exist_ok=True)
    return path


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


# --- AC1: the run-associated database wins over the package's own copy -----

def test_platform_row_reads_the_run_associated_database_not_the_package_copy(tmp_path):
    run_fingerprint = "RUN-ASSOCIATED-FINGERPRINT-MARKER"
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", body_snippet=f"...{run_fingerprint}...")],
        verdicts=[_verdict_row()],
        run_platforms_db=[{"platform": _PLATFORM, "zone": "azurewebsites.net",
                            "body_fingerprint": run_fingerprint,
                            "confirmation": "body_fingerprint"}],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert run_fingerprint in block
    # F17: "matched" alone cannot fail - it is a substring of "not matched"
    # too, so an inverted match/no-match verdict would stay green. Assert
    # the exact rendered phrase instead, and that its negation is absent.
    assert f"{run_fingerprint} - matched" in block
    assert f"{run_fingerprint} - not matched" not in block
    # the real package copy's own Azure App Service fingerprint must never
    # leak into a render served from a differing run-associated database
    assert "404 Web Site not found" not in block
    assert os.path.join(run_dir, "platforms.json") in block


def test_platform_row_body_fingerprint_not_matched_when_absent_from_body(tmp_path):
    # F17 AC1: the test above only ever exercises a body that DOES contain
    # the fingerprint, so an inverted match/no-match verdict would stay
    # green. This is the distinguishable negative case.
    run_fingerprint = "RUN-ASSOCIATED-FINGERPRINT-MARKER"
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", body_snippet="...completely unrelated body...")],
        verdicts=[_verdict_row()],
        run_platforms_db=[{"platform": _PLATFORM, "zone": "azurewebsites.net",
                            "body_fingerprint": run_fingerprint,
                            "confirmation": "body_fingerprint"}],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert f"{run_fingerprint} - not matched" in block
    assert f"{run_fingerprint} - matched" not in block


def test_platform_row_provenance_states_path_and_hash(tmp_path):
    run_dir = _build_run(
        tmp_path,
        verdicts=[_verdict_row()],
        run_platforms_db=[{"platform": _PLATFORM, "body_fingerprint": "X"}],
    )
    path = os.path.join(run_dir, "platforms.json")
    with open(path, "rb") as f:
        raw = f.read()
    import hashlib
    digest = hashlib.sha256(raw).hexdigest()

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert path in block
    assert digest in block


# --- AC2: an absent body fingerprint must never read as "not matched" ------

def test_null_fingerprint_in_run_db_renders_neither_matched_nor_not_matched(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture("/mcp", body_snippet="whatever this host actually returned")],
        verdicts=[_verdict_row()],
        run_platforms_db=[{"platform": _PLATFORM, "zone": "azurewebsites.net",
                            "body_fingerprint": None, "confirmation": "cname"}],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert "matched" not in block.lower()
    assert "azurewebsites.net" in block


# --- AC3: no run-associated database -> unidentified, no platform row ------

def test_no_run_associated_db_renders_unidentified_and_no_platform_row(tmp_path):
    from darkhosts.platforms import PLATFORMS as package_platforms
    assert any(e.get("platform") == _PLATFORM for e in package_platforms), (
        "test assumes the package's own copy carries this platform, so a "
        "silent fallback to it would otherwise go unnoticed"
    )

    run_dir = _build_run(tmp_path, verdicts=[_verdict_row()])  # no platforms.json beside it

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert "unidentified" in block
    assert "<h3><code>platforms.json</code> row in force</h3>" not in block
    # the package copy's own fingerprint for this platform must not appear
    assert "404 Web Site not found" not in block


# --- AC4: tenant-slot mechanism fields and host-shape exception render -----

def test_tenant_slot_mechanism_and_host_shape_exception_render_from_run_db(tmp_path):
    run_dir = _build_run(
        tmp_path,
        verdicts=[_verdict_row()],
        run_platforms_db=[{
            "platform": _PLATFORM,
            "zone": "azurewebsites.net",
            "mechanism": {"dangling_cname": True, "tenant_slot": True},
            "confirmation": "body_fingerprint",
            "body_fingerprint": "404 Web Site not found - reclaimed",
            "body_confirms_tenant_slot": True,
            "host_shape_exception": "single-label host only",
        }],
    )

    body = review.render_target_panel(run_dir, _TARGET, _HOST)
    block = _extract_stage_block(body, "Takeover judge")

    assert "mechanism: dangling_cname" in block
    assert "mechanism: tenant_slot" in block
    assert "body_confirms_tenant_slot" in block
    assert "host_shape_exception" in block
    assert "single-label host only" in block
