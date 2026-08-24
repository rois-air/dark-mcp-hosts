"""R09: what is new since the last review of this arm, computed from the
decision store (which keeps the run id a decision was made against)
rather than from any run's file mtime or directory name.

Fully offline - pure functions over in-memory rows plus a decisions
sqlite built fresh under tmp_path. No server, no network, no `claude`.
"""
import os

from analysis import decisions, review


def _verdict_row(target_id, host, run_id, confidence="low", takeoverable=False):
    return {
        "target_id": target_id,
        "host": host,
        "run_id": run_id,
        "resolution_status": "RESOLVES",
        "verdict": {
            "takeoverable": takeoverable,
            "method": "PROVIDER_FINGERPRINT",
            "platform": "Netlify",
            "confidence": confidence,
            "review": True,
        },
    }


_TARGET = "netlify1.example:443"
_HOST = "netlify1.example"


# --- AC1: verdict changed since the decision was recorded -----------------

def test_row_decided_then_verdict_changes_in_a_later_run_is_not_settled(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    run1 = _verdict_row(_TARGET, _HOST, "2026-08-20-run", confidence="low")
    decisions.write_decision(
        _TARGET, _HOST, "confirmed", "checked once", "reviewer", "2026-08-20T00:00:00Z",
        "2026-08-20-run", db_path=db_path,
    )

    run2 = _verdict_row(_TARGET, _HOST, "2026-08-22-run", confidence="high")
    rows = [run1, run2]

    state = review.review_change_state(rows, _TARGET, _HOST, db_path=db_path)
    assert state == "verdict_changed"
    assert state != "settled"


# --- AC2: reloading the same, unchanged run must not resurface as new -----

def test_row_decided_then_same_run_reloaded_unchanged_does_not_reappear_as_new(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    run1 = _verdict_row(_TARGET, _HOST, "2026-08-20-run", confidence="low")
    decisions.write_decision(
        _TARGET, _HOST, "confirmed", "checked once", "reviewer", "2026-08-20T00:00:00Z",
        "2026-08-20-run", db_path=db_path,
    )

    # Same run, same verdict, loaded again (e.g. a second `discover_run_dirs`
    # pass over an unchanged runs_dir) - not the regression case above.
    rows = [run1]

    state = review.review_change_state(rows, _TARGET, _HOST, db_path=db_path)
    assert state is None


def test_never_decided_row_is_new(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    rows = [_verdict_row(_TARGET, _HOST, "2026-08-20-run")]

    state = review.review_change_state(rows, _TARGET, _HOST, db_path=db_path)
    assert state == "never_decided"


# --- AC3: a superseded decision needs attention; its replacement does not -

def test_superseded_decision_needs_attention_but_its_replacement_does_not(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    run1 = _verdict_row(_TARGET, _HOST, "2026-08-20-run", confidence="low")
    decisions.write_decision(
        _TARGET, _HOST, "confirmed", "first look", "reviewer", "2026-08-20T00:00:00Z",
        "2026-08-20-run", db_path=db_path,
    )
    # Re-decided against the SAME run/verdict - the second decision
    # supersedes the first without the underlying verdict ever changing.
    decisions.write_decision(
        _TARGET, _HOST, "rejected", "false positive on closer look", "reviewer",
        "2026-08-21T00:00:00Z", "2026-08-20-run", db_path=db_path,
    )
    rows = [run1]

    history = decisions.read_history(_TARGET, _HOST, db_path=db_path)
    assert len(history) == 2
    superseded, live = history[0], history[1]
    assert superseded["superseded_by"] == live["id"]
    assert live["superseded_by"] is None

    assert review.decision_needs_attention(superseded, rows, _TARGET, _HOST) is True
    assert review.decision_needs_attention(live, rows, _TARGET, _HOST) is False

    # And at the pair level, it reads as decided-and-settled, not undecided.
    assert review.review_change_state(rows, _TARGET, _HOST, db_path=db_path) is None
