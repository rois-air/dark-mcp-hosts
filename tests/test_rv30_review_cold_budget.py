"""RV30: /review's own cold budget - the tab RV27's claimable test does not
cover.

dashboard-review.md's round-2 addenda measured `/review` at 5.23s cold
against the real `runs/` directory (8,627 verdict rows across 7 runs) before
R02/R19 landed their per-file-identity index and once-per-run (not
once-per-row) candidates read. Re-measured by hand against that same shape,
synthetically, after this branch's current `review.py`: 8,624 rows across 7
runs renders in ~0.3s, and 89,999 rows (RV27's own "an order of magnitude
over today's real count" scale) in ~3.2s - R02/R19 already fixed the defect
this story would otherwise have re-discovered. This test pins that so a
future change to `review.py` or `pipeline_reader.py` cannot silently
reintroduce the per-row file rescan RV27 found and fixed for `/claimable`.

Fully synthetic, built fresh under tmp_path - never reads the real `runs/`
directory (PEER-SAFETY, see test_rv27_claimable_bounded.py's own docstring).
"""
import json
import os
import time

import pytest

from analysis import review

# Same order-of-magnitude margin RV27 used for /claimable: today's real
# population is ~8,627 rows across 7 runs; this is 10x that.
_LARGE_N = 90_000
_RUNS = 7

# Generous on purpose, same reasoning as RV27's own budget: the point is not
# shaving milliseconds, it is that an O(rows x filesize) implementation
# (the shape RV27 found and fixed for /claimable) would take minutes here,
# not seconds. Measured at ~3.2s for this exact fixture.
_BUDGET_SECONDS = 20.0


def _build_run(run_dir, n, offset):
    os.makedirs(os.path.join(run_dir, "out"), exist_ok=True)
    verdicts = []
    candidates = []
    for i in range(offset, offset + n):
        target_id = f"t{i}.example:443"
        host = f"t{i}.example"
        verdicts.append({
            "target_id": target_id, "host": host, "resolution_status": "RESOLVES",
            "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
            "checked_at": "2026-08-24T00:00:00Z",
            "verdict": {"takeoverable": (i % 50 == 0), "method": "PROVIDER_FINGERPRINT",
                        "platform": "ExampleHost", "confidence": "high",
                        "review": (i % 37 == 0), "reason": "resolving_name_occupied"},
        })
        candidates.append({"target": target_id, "contradictions": []})
    with open(os.path.join(run_dir, review.VERDICTS_FILE), "w") as f:
        json.dump(verdicts, f)
    with open(os.path.join(run_dir, "out", "candidates.json"), "w") as f:
        json.dump({"candidates": candidates}, f)


def test_review_render_body_meets_budget_at_ten_times_todays_row_count(tmp_path):
    runs_root = str(tmp_path / "runs")
    per_run = _LARGE_N // _RUNS
    for r in range(_RUNS):
        _build_run(os.path.join(runs_root, f"2026-08-24-synthetic-{r}"), per_run, offset=r * per_run)

    start = time.monotonic()
    body = review.render_body(runs_root)
    elapsed = time.monotonic() - start

    assert elapsed < _BUDGET_SECONDS, (
        f"review.render_body took {elapsed:.1f}s for {per_run * _RUNS:,} rows across "
        f"{_RUNS} runs - budget is {_BUDGET_SECONDS}s; an implementation that re-scans "
        "a run's candidates.json once per row cannot meet this"
    )
    # contradictions_stats' own denominator - every row counted, none silently
    # dropped - renders unformatted (review.py:714), unlike a comma-grouped count.
    assert f"of {per_run * _RUNS} targets carrying a stage-4 verdict" in body
