"""R19: the queue re-read each run's candidates.json once per target - 4235
reads for 4287 loaded verdict rows across five run directories, each a full
parse of a 10-17MB file, measured at 12.8 minutes for the smallest single
arm's page load alone. `contradictions_stats` (analysis/review.py) is where
the fan-out happens: it calls `pipeline_reader.read_candidate` once per
unique (run_dir, target_id) pair. The fix caches each candidates.json's
parse per run directory, invalidated by the file's own (mtime_ns, size).

Fully offline: every run directory is built fresh under tmp_path, matching
the R08 pipeline-defect tests' own style. Parses are counted by wrapping
`json.load` and checking the underlying file object's name, never by timing
- a counting assertion is not flaky, a wall-clock one is.
"""
import json
import os

import pytest

from analysis import pipeline_reader as pr
from analysis import review

_HOST_TMPL = "host{n}.example-stand-in.com"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _verdict_row(n):
    host = _HOST_TMPL.format(n=n)
    target_id = f"{host}:443"
    return {
        "target_id": target_id, "host": host, "resolution_status": "DANGLING_CNAME",
        "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": False, "method": "NONE", "platform": None,
                    "confidence": "low", "review": True},
    }


def _write_run(runs_root, run_id, n_targets):
    run_dir = os.path.join(str(runs_root), run_id)
    verdicts = [_verdict_row(i) for i in range(n_targets)]
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    candidates = {
        "candidates": [
            {"target": row["target_id"], "contradictions": []} for row in verdicts
        ]
    }
    _write_json(os.path.join(run_dir, "out", "candidates.json"), candidates)
    return run_dir


class _CandidatesParseCounter:
    """Wraps json.load and counts only calls whose file object is a
    candidates.json - 04_verdicts.json and other stage files are parsed too
    and must not be counted as noise."""

    def __init__(self, monkeypatch):
        self.count = 0
        real_load = json.load

        def counting_load(fp, *args, **kwargs):
            name = getattr(fp, "name", "")
            if name.endswith("candidates.json"):
                self.count += 1
            return real_load(fp, *args, **kwargs)

        monkeypatch.setattr(pr.json, "load", counting_load)


@pytest.fixture(autouse=True)
def _clear_cache():
    pr._CANDIDATES_CACHE.clear()
    yield
    pr._CANDIDATES_CACHE.clear()


def test_candidates_file_parsed_at_most_once_per_run_directory(tmp_path, monkeypatch):
    run_a = _write_run(tmp_path, "run-a", n_targets=6)
    run_b = _write_run(tmp_path, "run-b", n_targets=7)

    counter = _CandidatesParseCounter(monkeypatch)
    body = review.render_body(str(tmp_path))

    assert body  # sanity: the queue actually rendered
    assert counter.count <= 2, (
        f"expected at most one parse per run directory (2 run dirs), got {counter.count}"
    )


def test_parse_count_does_not_scale_with_target_count(tmp_path, monkeypatch):
    """Negative case pinning the defect: a per-target implementation reads
    the file once per unique (run_dir, target_id) pair. 20 targets across
    two runs would read the file 20 times under the old code; the fixed
    code must still read it at most twice (once per run directory)."""
    _write_run(tmp_path, "run-a", n_targets=11)
    _write_run(tmp_path, "run-b", n_targets=9)

    counter = _CandidatesParseCounter(monkeypatch)
    review.render_body(str(tmp_path))

    assert counter.count <= 2
    assert counter.count < 20, "parse count scaled with the number of targets, not runs"


def test_a_rerun_that_rewrites_candidates_json_is_picked_up_not_memoised(tmp_path):
    run_dir = _write_run(tmp_path, "run-a", n_targets=1)
    target_id = _verdict_row(0)["target_id"]

    rows = review.load_verdict_rows(str(tmp_path))
    known_before, unknown_before, total_before = review.contradictions_stats(rows)
    assert known_before == 0  # empty contradictions list: present, not "known"
    assert unknown_before == 0
    assert total_before == 1

    # A pipeline re-run rewrites the file with a real contradiction - the
    # new content is a different size, so the cache's file-identity check
    # cannot mistake it for the old file even on a coarse mtime clock.
    _write_json(
        os.path.join(run_dir, "out", "candidates.json"),
        {"candidates": [{"target": target_id, "contradictions": ["cross_port_mismatch"]}]},
    )

    rows = review.load_verdict_rows(str(tmp_path))
    known_after, unknown_after, total_after = review.contradictions_stats(rows)
    assert known_after == 1, "the second render served a memoised index, not the rewritten file"
    assert unknown_after == 0
    assert total_after == 1
