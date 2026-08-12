"""T19 acceptance criteria: second-vantage re-probe classification.

darkhosts/second_vantage.py is pure analysis over capture-shaped records -
no live network call anywhere in it (see its module docstring for why a
genuine second vantage can never come from this repo's own single egress).
tests/fixtures/t19_reference/ is a synthetic-but-scale-matched demonstration
fixture (see its README for why it isn't - and can't be - a live result).
"""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from darkhosts.second_vantage import (
    CDN_ROUTING_403,
    INDETERMINATE_WAF,
    MIN_SAMPLE_SIZE,
    NETWORK_UNREACHABLE,
    RECOVERED,
    classify_second_vantage_capture,
    sample_targets,
    summarize_second_vantage,
)

REPO = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_DIR = REPO / "tests" / "fixtures" / "t19_reference"


def _capture(**overrides):
    base = {"layer_reached": "http", "http_status": 200, "headers": {}, "body_snippet": "", "error": None}
    base.update(overrides)
    return base


# --- AC2: Cloudflare WAF signatures -> INDETERMINATE_WAF, never dead -------

AIR_DOCS = pathlib.Path(os.environ.get("AIR_DOCS_PATH", "/data/dev/air/docs"))


def _air_errorbar():
    """The migrated instrument-error-bar text (was FINDINGS.md), or skip."""
    if not (AIR_DOCS / "findings.md").is_file():
        pytest.skip(f"air doc set not at {AIR_DOCS} (set AIR_DOCS_PATH)")
    f = AIR_DOCS / "stages" / "2-probe-and-classify.md"
    assert f.is_file(), f"migrated doc missing: {f}"
    return f.read_text()


def test_cloudflare_cf_ray_403_is_indeterminate_waf():
    c = _capture(http_status=403, headers={"Server": "cloudflare", "CF-RAY": "abc123-LAX"})
    assert classify_second_vantage_capture(c) == INDETERMINATE_WAF


def test_cloudflare_challenge_body_is_indeterminate_waf():
    c = _capture(http_status=403, body_snippet="Just a moment...please wait")
    assert classify_second_vantage_capture(c) == INDETERMINATE_WAF


def test_indeterminate_waf_is_never_confused_with_dead_states():
    c = _capture(http_status=403, headers={"CF-RAY": "abc"})
    result = classify_second_vantage_capture(c)
    assert result != NETWORK_UNREACHABLE
    assert result not in ("DEAD_A_RECORD", "UNREACHABLE")


# --- AC3: tcp-layer failures -> network-layer unreachable, error preserved -

@pytest.mark.parametrize("error_name", ["ConnectTimeout", "ConnectError"])
def test_tcp_layer_failure_is_network_unreachable_not_waf(error_name):
    c = _capture(layer_reached="tcp", http_status=None, error=error_name, headers={}, body_snippet=None)
    assert classify_second_vantage_capture(c) == NETWORK_UNREACHABLE


def test_classify_never_mutates_the_input_capture():
    c = _capture(layer_reached="tcp", http_status=None, error="ConnectTimeout")
    before = dict(c)
    classify_second_vantage_capture(c)
    assert c == before  # the specific error stays exactly as recorded


def test_tls_only_reach_is_also_network_unreachable():
    c = _capture(layer_reached="tls", http_status=None, error="SSLError")
    assert classify_second_vantage_capture(c) == NETWORK_UNREACHABLE


# --- Requirement 5: CDN/ALB routing 403s -> attribution problem, not WAF, --
# --- not a liveness result --------------------------------------------------

def test_awselb_403_is_cdn_routing_not_waf():
    c = _capture(http_status=403, headers={"Server": "awselb/2.0"})
    assert classify_second_vantage_capture(c) == CDN_ROUTING_403


def test_cloudfront_403_is_cdn_routing_not_waf():
    c = _capture(http_status=403, headers={"Server": "CloudFront"})
    assert classify_second_vantage_capture(c) == CDN_ROUTING_403


def test_vercel_429_is_cdn_routing_not_recovered():
    c = _capture(http_status=429, headers={"Server": "Vercel"})
    assert classify_second_vantage_capture(c) == CDN_ROUTING_403


def test_plain_200_is_recovered():
    c = _capture(http_status=200)
    assert classify_second_vantage_capture(c) == RECOVERED


def test_attribution_queue_excludes_recovered_and_unreachable():
    captures = {
        "a": _capture(http_status=200),
        "b": _capture(http_status=403, headers={"Server": "awselb/2.0"}),
        "c": _capture(layer_reached="tcp", http_status=None, error="ConnectError"),
    }
    summary = summarize_second_vantage(captures)
    assert summary["attribution_queue"] == ["b"]
    assert "a" not in summary["attribution_queue"]
    assert "c" not in summary["attribution_queue"]


# --- Sample size floor -------------------------------------------------------

def test_min_sample_size_is_at_least_100():
    assert MIN_SAMPLE_SIZE >= 100


def test_sample_size_below_floor_rejected():
    with pytest.raises(ValueError):
        sample_targets(range(500), sample_size=10)


def test_sample_targets_deterministic_for_a_given_seed():
    pool = [f"t{i}" for i in range(1000)]
    first = sample_targets(pool, sample_size=150, seed=42)
    second = sample_targets(pool, sample_size=150, seed=42)
    assert first == second
    assert len(first) == 150


def test_sample_targets_returns_whole_pool_when_smaller_than_sample_size():
    pool = [f"t{i}" for i in range(50)]
    assert sample_targets(pool, sample_size=MIN_SAMPLE_SIZE) == pool


# --- AC1: recovery rate reported as a percentage with its sample size ------

def _fixture_captures():
    return json.load(open(FIXTURE_DIR / "reprobe_sample.json"))


def _fixture_summary():
    return json.load(open(FIXTURE_DIR / "summary.json"))


def test_fixture_sample_meets_the_story_floor():
    assert len(_fixture_captures()) >= MIN_SAMPLE_SIZE


def test_committed_summary_matches_summarize_function():
    assert summarize_second_vantage(_fixture_captures()) == _fixture_summary()


def test_fixture_regenerates_byte_identical():
    script = FIXTURE_DIR / "generate_reprobe_fixture.py"
    committed = (FIXTURE_DIR / "reprobe_sample.json").read_text()
    subprocess.run([sys.executable, str(script)], check=True, cwd=FIXTURE_DIR)
    regenerated = (FIXTURE_DIR / "reprobe_sample.json").read_text()
    assert regenerated == committed


def test_findings_reports_recovery_rate_and_sample_size():
    text = _air_errorbar()
    summary = _fixture_summary()
    assert "T19" in text
    assert str(summary["sample_size"]) in text
    pct = f"{summary['recovery_rate'] * 100:.1f}%"
    assert pct in text or f"{summary['recovery_rate'] * 100:.0f}%" in text


def test_findings_labels_the_demonstration_as_synthetic_not_live():
    text = _air_errorbar().lower()
    idx = text.find("mechanism landed")
    assert idx != -1
    window = text[idx: idx + 2500]
    assert "synthetic" in window or "demonstration" in window
    assert "not yet" in window or "pending" in window
