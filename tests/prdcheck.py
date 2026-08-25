"""D59: reusable helpers for checking a story's own requirement/acceptance
text against what the live page actually renders.

Round 5 found two stories (D21, D45) marked passes:true with a REQUIRED
string absent from the rendered page, and a third pair (D54, D29) marked
passes:true while a request their own acceptance criteria named by example
(`?host=%25`) crashed with a 500. In every case the criterion was checked
against a function's return value or eyeballed once, never re-derived
against prd.json's own wording. These helpers make that re-derivation
mechanical: extract exactly what a requirement or acceptance criterion
names, then let the caller assert it against real rendered bytes or a real
HTTP response - never against itself.

Two things a criterion can name:
  - literal COPY, prd.json's own convention for quoting it: '...'
  - an example REQUEST, always plain text, never quoted: ?param=value

This module has no notion of which route a story covers or what a
criterion's number should be - that mapping lives with whichever test
applies it. It is the extraction and the anchor-text isolation that are
reusable, not a per-story lookup table.
"""
import json
import os
import re

# ponytail: the live PRD's filename is per-branch, not global. Root prd.json
# belongs to the pipeline on main and is NOT a candidate here - the rebase
# proved why: main's prd.json arrived, this list fell through to it, and the
# census sweeps started asserting census copy against the PIPELINE's stories.
# Candidates are census-owned only; none existing means no PRD governs this
# branch right now, and the sweeps skip rather than fail.
_REPO = os.path.join(os.path.dirname(__file__), "..")
PRD_PATH = next(
    (c for c in (
        os.environ.get("CENSUS_PRD"),
        os.path.join(_REPO, "census-prd.json"),
    ) if c and os.path.exists(c)),
    os.path.join(_REPO, "census-prd.json"),
)


def prd_exists():
    """Is there a PRD governing this branch? Sweeps skip when there isn't."""
    return os.path.exists(PRD_PATH)

# A possessive/contraction apostrophe ("mockup's own", "don't") sits right
# against a letter on at least one side; a delimiting quote mark does not -
# the lookaround pair below is what tells "'registries'" apart from the
# apostrophe in "mockup's" two words earlier in the same sentence.
_QUOTED_RE = re.compile(r"(?<![\w])'([^']+?)'(?![\w])")
_REQUEST_RE = re.compile(r"\?[A-Za-z_][\w.]*=[^\s,;)]+")
_ANCHOR_RE = re.compile(r"<a\b[^>]*>(.*?)</a>", re.DOTALL)


def load_prd():
    with open(PRD_PATH) as f:
        return json.load(f)


def story(story_id):
    for s in load_prd()["stories"]:
        if s["id"] == story_id:
            return s
    raise KeyError(f"no story {story_id!r} in prd.json")


def quoted_literals(text):
    """Every single-quoted substring in `text` - prd.json's own convention
    for naming approved copy or a specific required word."""
    return _QUOTED_RE.findall(text)


def example_requests(text):
    """Every `?param=value` substring in `text`, in first-seen order,
    deduplicated - prd.json names these as plain prose, never quoted."""
    seen = []
    for m in _REQUEST_RE.findall(text):
        if m not in seen:
            seen.append(m)
    return seen


def anchor_text_nodes(html_text):
    """The visible TEXT of every `<a ...>...</a>` anchor in `html_text`,
    href excluded - so a check for required copy can't be satisfied by a
    substring that only appears inside the href's urlencoded query string."""
    return _ANCHOR_RE.findall(html_text)
