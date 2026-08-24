"""R20: every /review counter states its grain, and the contradictions
denominator's wording matches the population it actually counts.

Fully offline - every run directory is built fresh under tmp_path, matching
R03/R08's own test style. `review.render_body` is driven directly, never
over HTTP.
"""
import json
import os
import re

from analysis import pipeline_reader as pr
from analysis import review

_HOST = "mcp.example-stand-in.com"


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _host_row(i, review_flag=True, takeoverable=False):
    host = f"dead{i}.{_HOST}"
    return {
        "target_id": f"{host}:443", "host": host, "resolution_status": "RESOLVES",
        "rdap_status": "NOT_APPLICABLE", "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": takeoverable, "method": "PROVIDER_FINGERPRINT",
                    "platform": "Netlify", "confidence": "low", "review": review_flag},
    }


def _target_row(i):
    """The exact shape s4_takeover.py writes for a DEAD_A_RECORD target with
    no dark hostname to judge - host None, review flagged."""
    target_id = f"nohost{i}.{_HOST}:443"
    return {
        "target_id": target_id, "host": None, "resolution_status": "DEAD_A_RECORD",
        "rdap_status": "INCONCLUSIVE", "judged_host": None, "provenance": None,
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {"takeoverable": False, "method": "NONE", "platform": None,
                    "confidence": "low", "review": True},
    }


def _write_run(runs_root, verdicts, run_id="run1"):
    run_dir = os.path.join(str(runs_root), run_id)
    _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    return run_dir


# --- AC1: the resolve counter names both numbers and both grains -----------

def test_resolve_counter_names_both_numbers_and_both_grains(tmp_path):
    rows = [_host_row(i) for i in range(2)] + [_target_row(i) for i in range(5)]
    _write_run(tmp_path / "runs", rows)

    body = review.render_body(str(tmp_path / "runs"))

    assert re.search(r'<span class="n">2</span>\s*host-grain resolve rows', body)
    assert re.search(r'<span class="n">5</span>\s*target-grain resolve rows', body)

    # Negative case: no single combined total (7) rendered as "N resolve rows"
    # anywhere on the page - not just inside the qtabs block. The Resolve
    # queue's own <h3> and the collapsed queue-region summary badge render
    # the identical count and must not silently re-sum it.
    assert not re.search(r"\b7\s*resolve\b", body)
    assert "7 rows in" not in body
    # Negative case: "rows" alone is not the only grain word present - it must
    # be accompanied by "host-grain" / "target-grain" wherever a resolve
    # total is rendered.
    for m in re.finditer(r'<span class="n">\d+</span>\s*([a-z -]*resolve rows)', body):
        assert "grain" in m.group(1), m.group(1)
    assert re.search(r"2 host-grain[^0-9]*5 target-grain rows in \d+ groups", body)
    assert re.search(r"0 host-grain verify.*2 host-grain resolve.*5 target-grain resolve", body)


# --- AC2: all three top-level counters carry a grain word ------------------

def test_all_three_counters_carry_a_grain_word(tmp_path):
    rows = [_host_row(0, review_flag=False, takeoverable=True), _host_row(1)]
    run_dir = _write_run(tmp_path / "runs", rows)
    _write_json(os.path.join(run_dir, "out", "candidates.json"),
                {"candidates": [{"target": rows[0]["target_id"], "contradictions": ["takeoverable_and_review"]}]})

    body = review.render_body(str(tmp_path / "runs"))

    counters = re.findall(r'<div class="qtab"><span class="n">\d+</span>[^<]*', body)
    assert len(counters) >= 3, body
    grain_words = ("host", "target")
    for counter in counters:
        assert any(word in counter for word in grain_words), counter


# --- AC3: the contradictions denominator's wording matches its population --

def test_contradictions_denominator_describes_the_verdict_population(tmp_path):
    # Ten candidates, but only three targets carry a stage-4 verdict at all -
    # the denominator must describe the three, never the ten.
    verdict_rows = [_host_row(i, review_flag=False, takeoverable=(i == 0)) for i in range(3)]
    run_dir = _write_run(tmp_path / "runs", verdict_rows)
    candidates = {
        "candidates": [
            {"target": verdict_rows[i]["target_id"] if i < 3 else f"extra{i}.{_HOST}:443",
             "contradictions": []}
            for i in range(10)
        ]
    }
    _write_json(os.path.join(run_dir, "out", "candidates.json"), candidates)

    body = review.render_body(str(tmp_path / "runs"))

    match = re.search(r'of (\d+) targets carrying a stage-4 verdict', body)
    assert match, body
    assert int(match.group(1)) == 3

    # Negative case: the denominator's wording must never describe the
    # candidates population (10) instead of the verdict population (3).
    assert "candidates.json for" not in body
    assert not re.search(r"of 10 targets", body)
