"""D116: mockup-review-console.html is a user-approved design record for a
FUTURE feature that has NOT been funded - only the mockup, drawn from real
stage-4 verdicts on the peer's pipeline, was approved on 2026-08-23. Two
things went wrong before this story: the file was twice deleted (destroying
approved work) and, separately, it once carried the operator's real contact
address and broke tests/test_detection_only.py. At the time, this story was satisfied by
building NOTHING - no route, handler, query or nav entry - and keeping the
file in place, inert, and clean of any real contact address.

SUPERSEDED IN PART, 2026-08-24. The feature was subsequently built under the
user's direction as stories R01-R29 on the review-console branch, and that
branch has now been rebased onto this one, so `/review` is served by
analysis/review.py. D116's premise - that the feature is unfunded and must
stay unbuilt - no longer holds, and `test_no_route_serves_the_review_console`
has been retired rather than left asserting the opposite of what shipped.

What survives is everything D116 was protecting that is still true, and both
halves exist because of a real incident: the mockup file was twice deleted,
destroying approved design work, and it once carried the operator's real
contact address and broke tests/test_detection_only.py. So the mockup must
still be present, non-empty, and the running code must not serve or import
the mockup HTML itself - it is a design record, not a template.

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


# RETIRED 2026-08-24: test_no_route_serves_the_review_console asserted that no
# route may mention "review", which was correct while the feature was unfunded
# and is now the opposite of what R01-R29 shipped. Kept as a note rather than
# deleted, so a reader who finds D116 in prd.json can see why its strongest
# assertion is gone instead of assuming it was quietly dropped to make a suite
# green. The mockup-integrity checks above are D116's surviving content.
