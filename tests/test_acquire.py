"""acquire.py skeleton (T36): approvals contract, deterministic order, and
the per-run log. No registrar/platform client exists yet - these tests
assert the shape and the safety property (a purchase path is unreachable),
not any real acquisition, entirely offline.
"""
import json

import pytest

import acquire


def _write_approvals(tmp_path, rows):
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps(rows))
    return str(path)


def test_one_row_per_approval_each_status_from_the_vocabulary(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [
        {"domain": "b.example"},
        {"domain": "a.example"},
        {"platform": "vercel", "slot": "foo-bar"},
    ])
    out_path = acquire.main(approvals, dry_run=True)
    written = json.load(open(out_path))
    assert len(written["rows"]) == 3
    for row in written["rows"]:
        assert row["status"] in acquire.ALL_STATUSES


def test_rows_are_processed_in_deterministic_domain_slot_order(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [
        {"domain": "zebra.example"},
        {"platform": "railway", "slot": "abc"},
        {"domain": "apple.example"},
    ])
    out_path = acquire.main(approvals, dry_run=True)
    written = json.load(open(out_path))
    ordered = [acquire._sort_key(r) for r in written["rows"]]
    assert ordered == sorted(ordered)
    assert ordered[0] == "apple.example"


def test_dry_run_is_the_default_and_never_reaches_a_purchase_path(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    out_path = acquire.main(approvals)  # no dry_run kwarg - must default True
    written = json.load(open(out_path))
    assert written["dry_run"] is True
    assert written["rows"][0]["status"] == "DRY_RUN"


def test_explicit_live_flag_still_cannot_purchase_or_claim_without_a_client(tmp_path, monkeypatch):
    """No registrar/platform client exists yet, so even opting into --live
    must never come back PURCHASED or CLAIMED - there is nothing behind the
    flag to reach that path with."""
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [
        {"domain": "gone.example"},
        {"platform": "vercel", "slot": "foo-bar"},
    ])
    out_path = acquire.main(approvals, dry_run=False)
    written = json.load(open(out_path))
    assert written["dry_run"] is False
    statuses = {r["domain"]: r["status"] for r in written["rows"] if "domain" in r}
    assert statuses["gone.example"] == "REGISTRAR_ERROR"
    platform_row = next(r for r in written["rows"] if r.get("platform") == "vercel")
    assert platform_row["status"] == "PLATFORM_ERROR"
    for row in written["rows"]:
        assert row["status"] not in ("PURCHASED", "CLAIMED")


def test_two_runs_same_date_produce_two_files_second_time_suffixed(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "a.example"}])
    first = acquire.main(approvals, dry_run=True)
    second = acquire.main(approvals, dry_run=True)
    assert first != second
    written = sorted((tmp_path / "acquire").glob("*.json"))
    assert len(written) == 2, [p.name for p in written]
    assert written[0].name.count("T") == 0 and "T" in written[1].name
    assert json.load(open(first))  # the first run's file was not overwritten


def test_approvals_may_be_a_bare_list_or_wrapped_in_a_dict(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    path = tmp_path / "wrapped.json"
    path.write_text(json.dumps({"approvals": [{"domain": "a.example"}]}))
    out_path = acquire.main(str(path), dry_run=True)
    written = json.load(open(out_path))
    assert len(written["rows"]) == 1


def test_acquire_dir_is_gitignored():
    import pathlib
    import subprocess
    repo = pathlib.Path(__file__).resolve().parent.parent
    result = subprocess.run(
        ["git", "-C", str(repo), "check-ignore", "--no-index", "acquire/2026-01-01.json"],
        capture_output=True, text=True)
    assert result.returncode == 0, "acquire/ is not gitignored"
