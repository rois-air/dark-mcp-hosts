"""D116: mockup-review-console.html is a user-approved design record for a
FUTURE feature that has NOT been funded - only the mockup, drawn from real
stage-4 verdicts on the peer's pipeline, was approved on 2026-08-23. Two
things went wrong before this story: the file was twice deleted (destroying
approved work) and, separately, it once carried the operator's real contact
address and broke tests/test_detection_only.py. This story is satisfied by
building NOTHING - no route, handler, query or nav entry - and keeping the
file in place, inert, and clean of any real contact address.

Fully offline: reads only files already in the tree. No network, no `claude`
subprocess, no live DB.
"""
import pathlib

REPO_DIR = pathlib.Path(__file__).resolve().parent.parent
MOCKUP_PATH = REPO_DIR / "mockup-review-console.html"


def test_mockup_review_console_exists_and_is_non_empty():
    assert MOCKUP_PATH.is_file(), "mockup-review-console.html must stay at the repo root"
    assert MOCKUP_PATH.stat().st_size > 0, "mockup-review-console.html must not be emptied"


def test_analysis_package_never_imports_or_serves_the_mockup():
    for path in sorted((REPO_DIR / "analysis").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text()
        assert "mockup-review-console" not in text, (
            f"{path} references mockup-review-console.html - "
            "D116 requires the feature stay unbuilt"
        )
        assert "review_console" not in text and "review-console" not in text, (
            f"{path} names a review-console implementation hook - "
            "D116 requires the feature stay unbuilt"
        )


def test_no_route_serves_the_review_console():
    from analysis import server

    for path, tab in server._ROUTES.items():
        assert "review" not in path and "review" not in tab, (
            f"route {path!r} -> {tab!r} looks like a review-console route; "
            "D116 forbids building this feature"
        )
