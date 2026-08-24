"""R21: the discriminating body block's prominence follows whether the body
actually decided this group's case - the matched platform's confirmation
route being a body fingerprint, or (no platform matched at all) nothing else
having decided either - never by the mere absence of a platform row. Offline
throughout: `render_target_panel` is driven directly with an injected
platforms_db, matching R05/R06's own test style.
"""
import json
import os

from analysis import pipeline_reader as pr
from analysis import review

_TARGET = "mcp.example-stand-in.com:443"
_HOST = "mcp.example-stand-in.com"

_BODY_PLATFORM = {
    "platform": "Example Body Platform",
    "cname_patterns": ["*.example-platform.test"],
    "body_fingerprint": "The specified bucket does not exist",
    "confirmation": "body",
    "vulnerable": True,
    "caveat": None,
}


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def _capture(body_snippet=""):
    return {
        "target_id": _TARGET, "host": _HOST, "path": "/", "probe_mode": "LEGACY",
        "method": "LEGACY", "layer_reached": "http", "http_status": 404,
        "headers": {"server": "nginx"}, "body_snippet": body_snippet, "tier": None,
        "dns": {"status": "OK"}, "observed_at": "2026-08-22T00:00:00Z",
    }


def _verdict_row(platform=None, method="NONE"):
    return {
        "target_id": _TARGET, "host": _HOST, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": _HOST, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": False, "method": method, "platform": platform,
                    "confidence": "low", "review": False},
    }


def _build_run(run_dir, captures, verdicts):
    run_dir = str(run_dir)
    _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), captures)
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    return run_dir


def _renders_prominently(panel):
    """"Prominent" per R06/R21 means the block sits above stage 1's own
    heading, never behind a disclosure."""
    marker = '<div class="card discriminating">'
    if marker not in panel:
        return False
    return panel.index(marker) < panel.index('<span class="name">Seed</span>')


# --- AC1: a platform whose confirmation IS a body fingerprint -------------

def test_body_fingerprint_confirmed_platform_renders_the_block_prominently(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet="...The specified bucket does not exist...")],
        verdicts=[_verdict_row(platform="Example Body Platform", method="PROVIDER_FINGERPRINT")],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST, platforms_db=[_BODY_PLATFORM])
    assert _renders_prominently(panel)


# --- AC2: a registry-lookup verdict, no platform match --------------------

def test_registry_lookup_verdict_does_not_render_the_block_prominently(tmp_path):
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet="Not Found")],
        verdicts=[_verdict_row(platform=None, method="RDAP_UNREGISTERED")],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST, platforms_db=[_BODY_PLATFORM])
    assert not _renders_prominently(panel)

    # Negative case per AC2: the block must be hidden here because the
    # registry already decided the verdict, NOT merely because no platform
    # row matched - a target with no platform match AND no registry decision
    # (the base R06 case) still renders the block. A fix that regressed to
    # "hide whenever entry is None" would pass the assertion above but fail
    # this one.
    run_dir2 = _build_run(
        tmp_path / "no-registry-no-platform",
        captures=[_capture(body_snippet="Not Found")],
        verdicts=[_verdict_row(platform=None, method="NONE")],
    )
    panel2 = review.render_target_panel(run_dir2, _TARGET, _HOST, platforms_db=[_BODY_PLATFORM])
    assert _renders_prominently(panel2)


# --- AC3: still escaped in the promoted position ---------------------------

def test_body_stays_escaped_in_the_promoted_position(tmp_path):
    marker = "R21MARKER"
    malicious_body = f'<script>alert("{marker}")</script>'
    run_dir = _build_run(
        tmp_path,
        captures=[_capture(body_snippet=malicious_body)],
        verdicts=[_verdict_row(platform="Example Body Platform", method="PROVIDER_FINGERPRINT")],
    )
    panel = review.render_target_panel(run_dir, _TARGET, _HOST, platforms_db=[_BODY_PLATFORM])

    assert _renders_prominently(panel)
    assert "<script>" not in panel
    assert f'&lt;script&gt;alert(&quot;{marker}&quot;)&lt;/script&gt;' in panel
