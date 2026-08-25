"""RV27: /claimable must return within a stated time budget even when the
population is an order of magnitude larger than today's real 8,627 rows.

The real page never returned at all (curl -m 90 timing out with status 000
and zero bytes) because the old implementation re-opened 02_captures.jsonl
- and re-scanned 01_seed.json/03_state.json - once PER VERDICT ROW instead
of once per run directory: O(rows x filesize) instead of O(runs x filesize
+ rows). RV25's/RV26's own tests never caught this because they only ever
ran against small recorded fixtures.

Most fixtures here are fully synthetic: built fresh under tmp_path, never
copied out of `runs/` (PEER-SAFETY - that directory belongs to another
worktree's live pipeline, read-only, never written to, never assumed
complete). One test below (`test_claimable_returns_cold_against_the_real_runs_directory`)
is the exception RV27's verifier flagged as missing: this worktree DOES have
read access to that sibling pipeline's `runs/` directory - it is a plain
directory on the same machine, not a repo boundary - so AC1 ("returns cold
against the real runs/ directory within a stated budget") is exercised
directly against it, skipped (never failed) when that directory isn't
present, e.g. in CI or a fresh clone that never checked out the sibling
worktree. That test still never copies a byte of it into this repo.
"""
import json
import os
import time

import pytest

from analysis import claimable
from analysis import pipeline_reader as pr

# An order of magnitude over today's real 8,627 verdict rows across 7 run
# directories - large enough that an implementation which re-scans
# 02_captures.jsonl once per row cannot possibly meet the budget below.
_LARGE_N = 90_000

# Generous on purpose - the point isn't to shave milliseconds, it's that an
# O(rows x filesize) implementation would take minutes to hours here, not
# seconds. Written into the test per RV27's own requirement, not left as a
# prose claim nobody checks.
_BUDGET_SECONDS = 20.0


def _build_run(run_dir, n):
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
    with open(os.path.join(run_dir, pr.CAPTURES_FILE), "w") as f:
        for row in captures:
            f.write(json.dumps(row) + "\n")
    with open(os.path.join(run_dir, "platforms.json"), "w") as f:
        json.dump([{"platform": "ExampleHost", "claim_tenant_slot": False,
                     "claim_custom_domain": False, "tenant_slot_exception_pattern": None}], f)


# --- AC2/AC4: still returns inside budget at 10x today's row count, with --
# every row counted (bounding the render must not bound the counting) -----

def test_claimable_returns_within_budget_at_ten_times_todays_row_count(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_run(os.path.join(runs_root, "2026-08-24-synthetic"), _LARGE_N)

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


# --- AC1: the real directory, not a fixture -------------------------------

_REAL_RUNS_DIR = "/data/dev/dark-mcp-hosts/runs"

# Measured on the real runs/ directory (13 run dirs, 21,647 verdict rows,
# ~2GB of 02_captures.jsonl spread across run-directory paths that collapse
# to ~341MB of ACTUALLY-unique bytes once hardlinked duplicates are
# recognised by identity - a re-judgement run that only re-checks DNS/RDAP
# leaves 02_captures.jsonl untouched, and it is a literal hardlink shared by
# up to six run directories on this real population) at ~18-19s cold on a
# dev machine. Budgeted with real headroom for a slower machine, not shaved
# to the observed number - the point is "bounded and predictable", not
# "as fast as this one box measured it".
_REAL_DIR_BUDGET_SECONDS = 45.0


@pytest.mark.skipif(
    not os.path.isdir(_REAL_RUNS_DIR),
    reason=(
        f"{_REAL_RUNS_DIR} is another worktree's live pipeline output, not "
        "checked into this repo - skipped where it isn't present (CI, a "
        "fresh clone that never checked out the sibling worktree)."
    ),
)
def test_claimable_returns_cold_against_the_real_runs_directory():
    """AC1, exercised directly rather than written off as unexercisable -
    this worktree has plain filesystem read access to the sibling pipeline's
    runs/ directory. Read-only, per PEER-SAFETY: nothing here is copied into
    tests/fixtures/ and nothing is ever opened for writing under runs/."""
    # RV27 requirement: "measure the FIRST request after a restart" - clear
    # every pipeline_reader cache so this call pays the real, un-warmed cost
    # a freshly started server would pay, never a cost some earlier test in
    # this same process already paid on its behalf.
    pr._JSON_ARRAY_CACHE.clear()
    pr._CAPTURES_CACHE.clear()
    pr._CAPTURES_WINDOW_CACHE.clear()
    pr._CANDIDATES_CACHE.clear()

    start = time.monotonic()
    body = claimable.render_body(_REAL_RUNS_DIR)
    elapsed = time.monotonic() - start

    assert body  # non-empty - the original defect returned zero bytes, not a slow page
    assert "<h2>Claimable MCP endpoints</h2>" in body
    assert elapsed < _REAL_DIR_BUDGET_SECONDS, (
        f"render_body against the real {_REAL_RUNS_DIR} took {elapsed:.1f}s - "
        f"budget is {_REAL_DIR_BUDGET_SECONDS}s"
    )
