"""freeze.py turns a finished run into a read-only snapshot.

Offline by construction: it only ever copies files and shells out to
chmod/sha256sum/git, so there is nothing to stub.
"""
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_dir(tmp_path):
    """The smallest run that exercises every branch: two arms' worth of seed
    shapes, a takeoverable verdict, and an all-null llm cache."""
    d = tmp_path / "run"
    d.mkdir()
    (d / "01_seed.json").write_text(json.dumps({"targets": [
        {"target_id": "a.example:443", "authority": "a.example", "port": 443,
         "sources": [{"source": "censys_web"}]},
        {"target_id": "b.example:80", "authority": "b.example", "port": 80,
         "sources": [{"source": "registry:official"}]},
    ]}))
    (d / "01_seed_stats.json").write_text('{"n": 2}')
    (d / "02_captures.jsonl").write_text('{"target_id": "a.example:443"}\n')
    (d / "03_state.json").write_text(json.dumps([
        {"target_id": "a.example:443", "mcp_state": "MCP_OPEN", "liveness": "HTTP_OK"},
        {"target_id": "b.example:80", "mcp_state": "UNREACHABLE", "liveness": "NO_DNS"},
    ]))
    (d / "04_verdicts.json").write_text(json.dumps([
        {"target_id": "b.example:80", "host": "b.example",
         "verdict": {"served": "NOTHING", "method": "RDAP_UNREGISTERED",
                     "claimable": {"grade": "HIGH", "via": "rdap", "reason": None}}},
    ]))
    (d / "05_llm.json").write_text(json.dumps(
        [{"target_id": "a.example:443", "llm": {"is_plausibly_mcp": None}}]))
    (d / "candidates.json").write_text(
        '{"header": {"funnel": {"seed_targets": 2}}, "candidates": []}')
    (d / "candidates.csv").write_text("target\na.example:443\n")
    (d / "run.log").write_text("probe log\n")
    return d


def _freeze(run, root, name, why="test"):
    return subprocess.run(
        [sys.executable, os.path.join(REPO, "freeze.py"), str(run), name, why],
        capture_output=True, text=True,
        env={**os.environ, "DARKHOSTS_SNAPSHOT_DIR": str(root)})


def test_freeze_writes_a_verifiable_read_only_snapshot(tmp_path):
    root = tmp_path / "snapshots"
    res = _freeze(_run_dir(tmp_path), root, "test-arm-2")
    assert res.returncode == 0, res.stderr
    snap = root / "test-arm-2"

    # Every file it wrote is listed in SHA256SUMS and every checksum matches -
    # the point of freezing is that a later reader can prove nothing drifted.
    check = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=snap,
                           capture_output=True, text=True)
    assert check.returncode == 0, check.stdout
    assert check.stdout.count(": OK") == 10

    man = json.loads((snap / "MANIFEST.json").read_text())
    # `sources` must stay a LIST of names: it is what a reader derives the arm
    # from, and 08-13/08-16 already publish it that way. Counts live beside it.
    # (08-10 predates the plural key and uses a bare `source` string - readers
    # need that fallback, but nothing new should add a shape.)
    assert man["seed"] == {
        "targets": 2, "distinct_names": 2,
        "ports": {"443": 1, "80": 1},
        "sources": ["censys_web", "registry:official"],
        "source_counts": {"censys_web": 1, "registry:official": 1},
    }
    assert man["mcp_state_histogram"] == {"MCP_OPEN": 1, "UNREACHABLE": 1}
    assert man["takeover"]["takeoverable_names"] == ["b.example"]
    # An all-null llm cache must be called out, not silently carried as data:
    # every census so far has had stage 5 either skipped or failing.
    assert "treat as if stage 5 did not run" in man["stage_5_llm"]
    # run.log is kept (gzipped) - the 08-13 and 08-16 snapshots dropped it and
    # lost the only record of how long stage 2 took.
    assert (snap / "run.log.gz").exists()

    for rel in ("MANIFEST.json", "02_captures.jsonl", "out/candidates.csv"):
        assert not os.access(snap / rel, os.W_OK), f"{rel} is still writable"


def test_freeze_refuses_to_overwrite(tmp_path):
    root = tmp_path / "snapshots"
    run = _run_dir(tmp_path)
    assert _freeze(run, root, "twice").returncode == 0
    again = _freeze(run, root, "twice")
    assert again.returncode != 0
    assert "refusing to overwrite" in again.stderr


@pytest.mark.parametrize("missing", ["04_verdicts.json", "05_llm.json"])
def test_freeze_tolerates_a_run_that_skipped_a_stage(tmp_path, missing):
    # 08-10 and 08-13 never ran stage 5; a run cut short has no verdicts.
    root = tmp_path / "snapshots"
    run = _run_dir(tmp_path)
    (run / missing).unlink()
    res = _freeze(run, root, "partial")
    assert res.returncode == 0, res.stderr
    assert missing not in json.loads(
        (root / "partial" / "MANIFEST.json").read_text())["stage_files"]
