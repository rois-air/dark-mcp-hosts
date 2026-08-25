"""RV27: /claimable must return within a stated time budget even when the
population is an order of magnitude larger than today's real 8,627 rows.

The real page never returned at all (curl -m 90 timing out with status 000
and zero bytes) because the old implementation re-opened 02_captures.jsonl
- and re-scanned 01_seed.json/03_state.json - once PER VERDICT ROW instead
of once per run directory: O(rows x filesize) instead of O(runs x filesize
+ rows). RV25's/RV26's own tests never caught this because they only ever
ran against small recorded fixtures.

Fully synthetic: every fixture here is built fresh under tmp_path, never
copied out of `runs/` (PEER-SAFETY - that directory belongs to another
worktree's live pipeline and this repo has no read access to it as test
data anyway).
"""
import json
import os
import time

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
