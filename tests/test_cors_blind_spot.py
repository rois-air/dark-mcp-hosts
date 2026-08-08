"""T22 acceptance criteria: the CORS/Origin blind-spot measurement.

cors_blind_spot.json is a committed, reproducible measurement (see
tests/fixtures/t22_reference/README.md for provenance and how to regenerate
it) of how many real targets show MCP endpoint proof only via stage 2's
active probe (Origin header + non-root path) and never in Shodan's own
passive seed banner - replacing the 1.3%-observed/25%-assumed argument with
a number, broken down by seed-banner stack fingerprint.
"""
import json
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
_T22_REFERENCE_DIR = REPO / "tests" / "fixtures" / "t22_reference"
_STACK_BUCKETS = ("uvicorn", "Express", "nginx", "no-Server", "Google Frontend", "cloudflare")


def _measurement():
    return json.load(open(_T22_REFERENCE_DIR / "cors_blind_spot.json"))


def test_delta_is_a_measurement_not_an_estimate():
    m = _measurement()
    # delta = targets proven only by the active probe = stage2-high minus
    # whichever of those already showed real proof in the seed banner too
    # (a set difference, not a plain subtraction - seed-high isn't
    # necessarily a subset of stage2-high).
    assert 0 <= m["delta_targets"] <= m["stage2_high_tier_targets"]
    assert m["delta_targets"] >= m["stage2_high_tier_targets"] - m["seed_already_high_tier_targets"]
    assert m["delta_rate"] == round(m["delta_targets"] / m["num_targets"], 4)
    # A measurement, not the 1.3%/25% argument it replaces.
    assert m["delta_rate"] not in (0.013, 0.25)


def test_delta_broken_down_by_every_named_stack():
    m = _measurement()
    for stack in _STACK_BUCKETS:
        assert stack in m["delta_by_stack"], f"{stack} missing from delta_by_stack"
        assert "delta" in m["delta_by_stack"][stack]
        assert "population" in m["delta_by_stack"][stack]


def test_uvicorn_delta_is_recorded_even_when_zero():
    # Acceptance criterion: any uvicorn-fingerprinted target yielding new
    # evidence must be counted and its stack recorded - the entry must exist
    # and be a real measured count, not silently omitted because it's zero.
    m = _measurement()
    uvicorn = m["delta_by_stack"]["uvicorn"]
    assert uvicorn["population"] > 0
    assert uvicorn["delta"] >= 0


def test_seed_cors_token_counts_match_the_cited_prd_numbers():
    # Self-check: this is the same stack/token logic prd.json's T22
    # description cites (Express 685/686, no-Server-header 1525/1559,
    # nginx 500/514, Google Frontend 57/60, cloudflare 3/3, uvicorn 8/31).
    # Matching those exactly validates the bucket logic before trusting the
    # NEW delta_by_stack number this story adds.
    m = _measurement()
    expected = {
        "Express": (685, 686),
        "no-Server": (1525, 1559),
        "nginx": (500, 514),
        "Google Frontend": (57, 60),
        "cloudflare": (3, 3),
        "uvicorn": (8, 31),
    }
    for stack, (carrying, population) in expected.items():
        got = m["seed_cors_mcp_token_by_stack"][stack]
        assert (got["carrying"], got["population"]) == (carrying, population), stack


def test_findings_md_flags_the_population_claims_as_needing_revision():
    findings = (REPO / "FINDINGS.md").read_text()
    assert "T22" in findings
    assert "CORS/Origin blind spot" in findings or "CORS/Origin blind-spot" in findings
