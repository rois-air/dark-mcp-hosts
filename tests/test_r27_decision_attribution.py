"""R27: a decision's attribution comes from the stored row, not a fixed
sentence naming the operator's configured contact regardless of what is
actually stored.

Fully offline - pure functions over in-memory rows plus a decisions sqlite
built fresh under tmp_path. No server, no network, no `claude`.
"""
import os
import re

from analysis import decisions, review

HERE = os.path.dirname(__file__)

# Same convention as tests/test_analysis_review_decisions.py's
# _REAL_ADDRESS_RE - kept local so this file has no cross-test-module import.
_ADDRESS_SHAPED_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", re.IGNORECASE)


def _verdict_row(target_id, host, run_id="2026-08-22-run"):
    return {
        "target_id": target_id,
        "host": host,
        "run_id": run_id,
        "resolution_status": "RESOLVES",
        "verdict": {
            "takeoverable": False,
            "method": "PROVIDER_FINGERPRINT",
            "platform": "Netlify",
            "confidence": "low",
            "review": True,
        },
    }


def _write_run(runs_root, run_id, rows):
    import json
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _recorded_decision_block(body):
    start = body.index('<div class="caveat"><b>Recorded decision:')
    end = body.index("</div>", start) + len("</div>")
    return body[start:end]


# --- AC1: null stored reviewer says so, never names anyone -----------------

def test_null_reviewer_says_not_recorded(tmp_path):
    runs_root = str(tmp_path / "runs")
    db_path = str(tmp_path / "census.sqlite")
    target, host = "netlify1.example:443", "netlify1.example"
    _write_run(runs_root, "2026-08-22-run", [_verdict_row(target, host)])

    decisions.write_decision(
        target, host, "confirmed", "checked once", None, "2026-08-22T00:00:00Z",
        "2026-08-22-run", db_path=db_path,
    )

    body = review.render_body(runs_root, selected=(target, host), decisions_db_path=db_path)
    block = _recorded_decision_block(body)

    assert "recorded by the reviewer was not recorded" in block
    # Negative case: the page must not name anyone for a null stored reviewer -
    # this is the shape a named reviewer's attribution takes instead.
    assert "recorded by reviewer " not in block
    assert "the operator" not in block.lower()


# --- AC2: two different stored reviewers render two different attributions -

def test_different_stored_reviewers_render_different_attributions(tmp_path):
    runs_root = str(tmp_path / "runs")
    db_path = str(tmp_path / "census.sqlite")
    target_a, host_a = "netlify1.example:443", "netlify1.example"
    target_b, host_b = "netlify2.example:443", "netlify2.example"
    _write_run(runs_root, "2026-08-22-run", [
        _verdict_row(target_a, host_a), _verdict_row(target_b, host_b),
    ])

    decisions.write_decision(
        target_a, host_a, "confirmed", "checked once", "alice@example.com",
        "2026-08-22T00:00:00Z", "2026-08-22-run", db_path=db_path,
    )
    decisions.write_decision(
        target_b, host_b, "confirmed", "checked once", "bob@example.com",
        "2026-08-22T00:00:00Z", "2026-08-22-run", db_path=db_path,
    )

    body_a = review.render_body(runs_root, selected=(target_a, host_a), decisions_db_path=db_path)
    body_b = review.render_body(runs_root, selected=(target_b, host_b), decisions_db_path=db_path)

    block_a = _recorded_decision_block(body_a)
    block_b = _recorded_decision_block(body_b)

    # Negative case: the defect this story fixes is both rendering the same
    # fixed sentence regardless of who is actually stored.
    assert block_a != block_b


# --- AC3: no address-shaped string ever reaches either rendered row --------

def test_no_address_shaped_string_in_rendered_attribution(tmp_path):
    runs_root = str(tmp_path / "runs")
    db_path = str(tmp_path / "census.sqlite")
    target_a, host_a = "netlify1.example:443", "netlify1.example"
    target_b, host_b = "netlify2.example:443", "netlify2.example"
    _write_run(runs_root, "2026-08-22-run", [
        _verdict_row(target_a, host_a), _verdict_row(target_b, host_b),
    ])

    decisions.write_decision(
        target_a, host_a, "confirmed", "checked once", "alice@example.com",
        "2026-08-22T00:00:00Z", "2026-08-22-run", db_path=db_path,
    )
    decisions.write_decision(
        target_b, host_b, "rejected", "false positive", None,
        "2026-08-22T00:00:00Z", "2026-08-22-run", db_path=db_path,
    )

    body_a = review.render_body(runs_root, selected=(target_a, host_a), decisions_db_path=db_path)
    body_b = review.render_body(runs_root, selected=(target_b, host_b), decisions_db_path=db_path)

    assert not _ADDRESS_SHAPED_RE.search(_recorded_decision_block(body_a))
    assert not _ADDRESS_SHAPED_RE.search(_recorded_decision_block(body_b))
