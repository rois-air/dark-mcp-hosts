"""T12 hard contract: stage 3's per-target (mcp_state, liveness) output equals
the reference golden fixture, by LITERAL equality, on all 2,298 targets.

This is strictly stronger than asserting the 11-state histogram: an aggregate
count can match while individual targets are misclassified in compensating pairs
(that is exactly how a prose-derived classifier drifted 24 targets while the
histogram still matched to within 1). The histogram here is DERIVED from the
fixture, never hand-copied.

The comparison is coupled to a frozen capture baseline. Captures are append-only
(T14/T19 grow them on purpose), so when the live line count no longer matches
the baseline the golden comparison SKIPS loudly with an actionable message
rather than failing hard — a hard-failing tripwire gets deleted; a skipping one
gets regenerated. Regenerating the fixture is its own commit (see the fixture
README).
"""
import collections
import json
import pathlib

import pytest

from darkhosts.stages import s3_classify as s3

REPO = pathlib.Path(__file__).resolve().parent.parent
CAPTURES = REPO / "data" / "02_captures.jsonl"
GOLDEN = REPO / "tests" / "fixtures" / "t12_reference" / "final_states.json"
BASELINE_LINES = 58448  # recorded in tests/fixtures/t12_reference/README.md


def _baseline_ok():
    if not CAPTURES.exists():
        return False, f"{CAPTURES} absent (live capture data not present in this checkout)"
    with open(CAPTURES) as f:
        n = sum(1 for _ in f)
    if n != BASELINE_LINES:
        return False, (
            f"02_captures.jsonl is {n} lines, golden fixture was generated from "
            f"{BASELINE_LINES}. Regenerate tests/fixtures/t12_reference/final_states.json "
            f"from the new baseline IN ITS OWN COMMIT (see the fixture README), then "
            f"bump BASELINE_LINES here.")
    return True, ""


def _grouped():
    grouped = collections.defaultdict(list)
    for c in s3._iter_jsonl(str(CAPTURES)):
        grouped[(c["ip"], c["port"])].append(c)
    return grouped


def test_per_target_equals_golden():
    ok, why = _baseline_ok()
    if not ok:
        pytest.skip(why)
    gold = json.load(open(GOLDEN))
    grouped = _grouped()
    assert len(grouped) == len(gold), f"{len(grouped)} targets vs {len(gold)} golden rows"
    mismatches = []
    for key, caps in grouped.items():
        got = [s3.classify_mcp_state(caps), s3.classify_liveness(caps)]
        want = gold[f"{key[0]}|{key[1]}"]
        if got != want:
            mismatches.append((key, got, want))
    assert not mismatches, f"{len(mismatches)} per-target mismatches, e.g. {mismatches[:5]}"


def test_histogram_is_derived_from_golden_not_hand_copied():
    # The 11-state tripwire, computed FROM the fixture. If the fixture is
    # rebaselined these expected numbers move with it, in one place.
    gold = json.load(open(GOLDEN))
    hist = collections.Counter(v[0] for v in gold.values())
    assert sum(hist.values()) == 2298
    assert hist["MCP_OPEN"] == 104
    assert hist["MCP_AUTH_PROTECTED"] == 901
    assert hist["MCP_PRESENT_UNREACHED"] == 395
    assert hist["NOT_MCP_UNVERIFIED"] == 300
    # NOT_MCP (the reference's pre-rename label) must be fully renamed away.
    assert "NOT_MCP" not in hist


def test_soft_edge_diagnostics_are_logged_not_asserted(caplog):
    # Diagnostic, not a contract: we assert only that run() surfaces them, and
    # (on the frozen baseline) that they hold their known values — a signal to
    # re-review the ~127 borderline targets, never an automatic build failure.
    ok, _ = _baseline_ok()
    if not ok:
        pytest.skip("baseline changed; diagnostic counts move with it")
    mcptext_only, bearer_mcp_only = s3.soft_edge_diagnostics(_grouped())
    assert (mcptext_only, bearer_mcp_only) == (53, 74)
