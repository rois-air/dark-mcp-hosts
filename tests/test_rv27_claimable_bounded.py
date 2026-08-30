"""RV27: /claimable must return within a stated time budget even when the
population is an order of magnitude larger than the 8,627 rows this story
was written against.

The real page never returned at all (curl -m 90 timing out with status 000
and zero bytes) because the old implementation re-opened 02_captures.jsonl
- and re-scanned 01_seed.json/03_state.json - once PER VERDICT ROW instead
of once per run directory: O(rows x filesize) instead of O(runs x filesize
+ rows). RV25's/RV26's own tests never caught this because they only ever
ran against small recorded fixtures.

Every fixture here is fully synthetic: built fresh under tmp_path, never
read out of `runs/`. That directory is gitignored and machine-local, so per
DASHBOARD.md's own testing section it cannot be test data - it is what the
budgets below were MEASURED against, not what they are asserted against.
The same split the two RV30 cold-budget tests make.

AC1 ("returns cold against the real runs/ directory within a stated budget")
is exercised by the budget test below rather than against `runs/` itself:
that test is cold by construction (every file is new, and pipeline_reader
keys its caches on `(st_dev, st_ino, mtime_ns, size)`, so nothing built
under tmp_path can ever be pre-warmed), and it runs at 90,000 rows - over
twice today's real 39,686 - spread across six run directories that share one
hardlinked 02_captures.jsonl, which is the real tree's own shape.
"""
import json
import os
import time

import pytest

from analysis import claimable
from analysis import pipeline_reader as pr

# An order of magnitude over the 8,627 verdict rows across 7 run directories
# this story was written against, and still 2.3x the 39,686 across 30 that
# `runs/` had grown to by 2026-08-30 - large enough that an implementation
# which re-scans 02_captures.jsonl once per row cannot meet the budget below.
_LARGE_N = 90_000

# The real tree's shape, not just its size: 30 run directories whose 23
# 02_captures.jsonl paths collapse to 5 unique inodes, because a re-judgement
# run that only re-checks DNS/RDAP leaves the captures untouched and hardlinks
# them in. The last test in this file asserts that shared file is parsed once
# rather than once per run dir; the budget below cannot - measured, keying
# pipeline_reader's cache by path instead of identity costs only ~26% here.
#
# ponytail: 6 x 15,000 rather than 6 x 90,000, so the file stays a ~6s test
# instead of a ~60s one. The trade is that the captures file the O(rows x
# filesize) defect would rescan is 15,000 lines, not 90,000 - a per-row scan
# is still 1.35e9 line-parses against a 20s budget, so the defect is caught
# with room to spare; only the multiplier shrank.
_RUNS = 6
_ROWS_PER_RUN = _LARGE_N // _RUNS

# Generous on purpose - the point isn't to shave milliseconds, it's that an
# O(rows x filesize) implementation would take minutes to hours here, not
# seconds. Written into the test per RV27's own requirement, not left as a
# prose claim nobody checks.
_BUDGET_SECONDS = 20.0


def _build_run(run_dir, n, captures_from=None):
    """`captures_from` hardlinks this run's 02_captures.jsonl to an earlier
    run's instead of writing its own - what the real pipeline does for a
    re-judgement run, and the only way to exercise pipeline_reader's
    identity-keyed (not path-keyed) cache."""
    os.makedirs(run_dir, exist_ok=True)
    verdicts = []
    seed_rows = []
    state_rows = []
    captures = []
    for i in range(n):
        target_id = f"t{i}.example:443"
        host = f"t{i}.example"
        verdicts.append({
            "target_id": target_id, "host": host, "resolution_status": "RESOLVES",
            "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
            "checked_at": "2026-08-24T00:00:00Z",
            "verdict": {"takeoverable": False, "method": "PROVIDER_FINGERPRINT",
                        "platform": "ExampleHost", "confidence": "high",
                        "review": False, "reason": "resolving_name_occupied"},
        })
        seed_rows.append({"target_id": target_id, "sources": ["censys"]})
        state_rows.append({"target_id": target_id, "resolution_status": "RESOLVES",
                            "liveness": "HTTP_OK", "mcp_state": "NOT_MCP_UNVERIFIED"})
        captures.append({
            "target_id": target_id, "ip": None, "port": 443, "host": host,
            "path": "/", "final_host": host, "final_path": "/", "method": "GET",
            "layer_reached": "http", "dns": {"status": "OK"}, "http_status": 200,
            "headers": {"server": "nginx"}, "body_snippet": "hi", "tier": None,
            "error": None, "cert_valid": True, "observed_at": "2026-08-24T00:00:00Z",
        })
    with open(os.path.join(run_dir, pr.VERDICTS_FILE), "w") as f:
        json.dump(verdicts, f)
    with open(os.path.join(run_dir, pr.SEED_FILE), "w") as f:
        json.dump(seed_rows, f)
    with open(os.path.join(run_dir, pr.STATE_FILE), "w") as f:
        json.dump(state_rows, f)
    captures_path = os.path.join(run_dir, pr.CAPTURES_FILE)
    if captures_from is not None:
        os.link(os.path.join(captures_from, pr.CAPTURES_FILE), captures_path)
    else:
        with open(captures_path, "w") as f:
            for row in captures:
                f.write(json.dumps(row) + "\n")
    with open(os.path.join(run_dir, "platforms.json"), "w") as f:
        json.dump([{"platform": "ExampleHost", "claim_tenant_slot": False,
                     "claim_custom_domain": False, "tenant_slot_exception_pattern": None}], f)


# --- AC2/AC4: still returns inside budget at 10x today's row count, with --
# every row counted (bounding the render must not bound the counting) -----

@pytest.mark.timing
def test_claimable_returns_within_budget_at_ten_times_todays_row_count(tmp_path):
    runs_root = str(tmp_path / "runs")
    first = os.path.join(runs_root, "2026-08-24-synthetic-0")
    _build_run(first, _ROWS_PER_RUN)
    for i in range(1, _RUNS):
        _build_run(os.path.join(runs_root, f"2026-08-24-synthetic-{i}"),
                   _ROWS_PER_RUN, captures_from=first)

    # Cold by construction: every file above was created moments ago, and
    # pipeline_reader keys its caches on (st_dev, st_ino, mtime_ns, size),
    # so no earlier test in this process can have warmed one of them.
    start = time.monotonic()
    body = claimable.render_body(runs_root)
    elapsed = time.monotonic() - start

    assert f"<b>{_LARGE_N:,}</b> judged" in body  # every row counted, none silently dropped
    assert elapsed < _BUDGET_SECONDS, (
        f"render_body took {elapsed:.1f}s for {_LARGE_N:,} rows - budget is "
        f"{_BUDGET_SECONDS}s; an implementation that re-opens 02_captures.jsonl "
        "per row cannot meet this"
    )
    # AC3: the render is bounded per tier (claimable.MAX_DETAIL_ROWS_PER_TIER)
    # even though the count above is exact for every one of the _LARGE_N rows
    # - a truncated view must say so, never read as the whole population.
    assert (
        f"Showing the first {claimable.MAX_DETAIL_ROWS_PER_TIER:,} of {_LARGE_N:,} rows "
        "in this tier"
    ) in body
    assert body.count('<details class="claim-row">') == claimable.MAX_DETAIL_ROWS_PER_TIER


# --- The structural property that actually fixes RV27 --------------------
#
# Wall-clock budgets are a smoke test; this is the proof. The number of
# times 02_captures.jsonl is opened must not grow with the number of
# verdict rows that reference it - an unpaged implementation opens it once
# PER ROW, so this assertion catches a regression back to that shape
# directly, with no dependence on machine speed or timing flakiness.

def test_captures_file_open_count_does_not_scale_with_row_count(tmp_path, monkeypatch):
    def opens_for(n):
        runs_root = str(tmp_path / f"runs-{n}")
        run_dir = os.path.join(runs_root, "2026-08-24-synthetic")
        _build_run(run_dir, n)
        captures_path = os.path.abspath(os.path.join(run_dir, pr.CAPTURES_FILE))
        count = [0]
        real_open = open

        def counting_open(path, *a, **kw):
            if os.path.abspath(str(path)) == captures_path:
                count[0] += 1
            return real_open(path, *a, **kw)

        with monkeypatch.context() as m:
            m.setattr("builtins.open", counting_open)
            claimable.render_body(runs_root)
        return count[0]

    small = opens_for(50)
    large = opens_for(500)
    assert small == large, (
        f"02_captures.jsonl was opened {small} time(s) for 50 rows and {large} "
        "time(s) for 500 rows - a per-row scan would open it 10x more for 10x "
        "the rows"
    )


def test_one_hardlinked_captures_file_is_parsed_once_not_once_per_run_dir(tmp_path, monkeypatch):
    """The other half of the real tree's shape, and the half a wall-clock
    budget cannot prove: re-keying pipeline_reader's cache from identity back
    to path costs ~26% at this scale, which still fits inside _BUDGET_SECONDS
    and so would slip past the budget test above unnoticed. Asserted on the
    open count instead - exact, and independent of machine speed."""
    runs_root = str(tmp_path / "runs")
    first = os.path.join(runs_root, "2026-08-24-synthetic-0")
    _build_run(first, 50)
    for i in range(1, _RUNS):
        _build_run(os.path.join(runs_root, f"2026-08-24-synthetic-{i}"), 50, captures_from=first)
    assert len({os.stat(os.path.join(runs_root, d, pr.CAPTURES_FILE)).st_ino
                for d in os.listdir(runs_root)}) == 1  # the fixture really is hardlinked

    count = [0]
    real_open = open

    def counting_open(path, *a, **kw):
        if os.path.basename(str(path)) == pr.CAPTURES_FILE:
            count[0] += 1
        return real_open(path, *a, **kw)

    with monkeypatch.context() as m:
        m.setattr("builtins.open", counting_open)
        claimable.render_body(runs_root)
    assert count[0] == 1, (
        f"one 02_captures.jsonl hardlinked into {_RUNS} run directories was opened "
        f"{count[0]} time(s) - a path-keyed cache opens it once per run dir, an "
        "identity-keyed one opens it once"
    )
