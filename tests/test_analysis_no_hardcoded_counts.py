"""D24: a hardcoded multi-digit count baked into a caveat/gloss string is
exactly how "1,608 IP-keyed rows / 1,072 MCP-positive / 305 open" survived a
fixture-set change untouched under a table whose own live counter had moved
on to a different grain entirely. This is a source-level guard against the
defect class recurring, not a value assertion - it never opens a DB.

Scoped to module-level string (or dict-of-strings) constants whose name
contains CAVEAT/GLOSS/MEANING - the naming convention every hand-authored
caveat/gloss string in analysis/*.py already follows (grep confirms it:
_TOP_CAVEAT, _CONFIDENCE_GLOSS, _DARK_WIDE_GLOSS,
_DARK_FIELD_DISAGREEMENT_CAVEAT, _EMPTY_DATE_CAVEAT, _ARM_CAVEAT,
_OVERSTATEMENT_CAVEAT, _PAAS_ZONE_MEANING, _PAAS_ZONE_CAVEAT,
_EVIDENCE_MEANING, _STATE_GLOSS, _REASON_GLOSS). A `{placeholder}` is fine -
that's a value substituted at render time from a live query; a bare digit
run is not.

Two narrow, explicit exceptions, because a blanket "no digit run" ban has
false positives that are not counts:
- A calendar date embedded in a specific, named, already-approved example
  (watch_reader's "since 08-10" - the coppertruth.net case) - `\\d{2}-\\d{2}`.
- "RFC 9728" (funnel's confidence gloss) - a protocol/spec number, not a
  measurement of this census.
Anything else with two or more consecutive digits is treated as a count and
rejected.
"""
import ast
import os
import re

HERE = os.path.dirname(__file__)
ANALYSIS_DIR = os.path.join(HERE, "..", "analysis")

_NAME_RE = re.compile(r"(CAVEAT|GLOSS|MEANING)", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{[^}]*\}")
_DATE_RE = re.compile(r"\b\d{2}-\d{2}\b")
_DIGIT_RUN_RE = re.compile(r"\d{2,}")
_ALLOWED_NUMERIC_TOKENS = {"9728"}  # RFC 9728 - a spec number, not a count


def _string_literals(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, ast.Dict):
        for value_node in node.values:
            yield from _string_literals(value_node)


def _caveat_gloss_assignments():
    for fname in sorted(os.listdir(ANALYSIS_DIR)):
        if not fname.endswith(".py"):
            continue
        path = os.path.join(ANALYSIS_DIR, fname)
        with open(path) as f:
            source = f.read()
        tree = ast.parse(source, filename=path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and _NAME_RE.search(target.id):
                    for literal in _string_literals(node.value):
                        yield fname, target.id, literal


def test_no_hardcoded_counts_in_caveat_or_gloss_strings():
    offenders = []
    for fname, name, literal in _caveat_gloss_assignments():
        stripped = _PLACEHOLDER_RE.sub("", literal)
        stripped = _DATE_RE.sub("", stripped)
        digit_runs = [
            run for run in _DIGIT_RUN_RE.findall(stripped)
            if run not in _ALLOWED_NUMERIC_TOKENS
        ]
        if digit_runs:
            offenders.append((fname, name, digit_runs, literal))
    assert not offenders, (
        "hardcoded count(s) found in a caveat/gloss constant - render the "
        f"value from a live query and use a {{placeholder}} instead: {offenders}"
    )


def test_the_scan_actually_finds_something_when_a_count_is_reintroduced():
    # A guard test that can never fail is not a guard - confirm the scan
    # logic itself flags a hardcoded count before trusting it to flag none.
    literal = "<b>1,479 IP-keyed hosts</b> are kept, never dropped."
    stripped = _PLACEHOLDER_RE.sub("", literal)
    stripped = _DATE_RE.sub("", stripped)
    digit_runs = [
        run for run in _DIGIT_RUN_RE.findall(stripped)
        if run not in _ALLOWED_NUMERIC_TOKENS
    ]
    assert digit_runs == ["479"]


def test_the_scan_found_at_least_one_real_caveat_or_gloss_constant():
    # Confirms the AST walk actually matched something in analysis/*.py,
    # rather than silently scanning zero files/constants and passing vacuously.
    assert len(list(_caveat_gloss_assignments())) >= 10
