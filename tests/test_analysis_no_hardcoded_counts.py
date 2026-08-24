"""D24: a hardcoded multi-digit count baked into a caveat/gloss string is
exactly how "1,608 IP-keyed rows / 1,072 MCP-positive / 305 open" survived a
fixture-set change untouched under a table whose own live counter had moved
on to a different grain entirely. This is a source-level guard against the
defect class recurring, not a value assertion - it never opens a DB.

Two scans, because one alone misses the defect class:

1. Module-level string (or dict-of-strings) constants whose name contains
   CAVEAT/GLOSS/MEANING - the naming convention most hand-authored
   caveat/gloss strings in analysis/*.py follow (grep confirms it:
   _TOP_CAVEAT, _CONFIDENCE_GLOSS, _DARK_WIDE_GLOSS,
   _DARK_FIELD_DISAGREEMENT_CAVEAT, _EMPTY_DATE_CAVEAT, _ARM_CAVEAT,
   _VERDICTS_FALLBACK_CAVEAT_TAIL, _PAAS_ZONE_MEANING, _PAAS_ZONE_CAVEAT,
   _EVIDENCE_MEANING, _STATE_GLOSS, _REASON_GLOSS).
2. D43: scan (1) is blind to a literal that is never assigned to a named
   constant at all - a render function that builds
   `'<div class="caveat">1,479 things...</div>'` inline, at the call site,
   with no separate CAVEAT-named variable to catch it. `targets.py`,
   `diff.py`, `retractions.py`, `runs.py` and `watch_reader.py` each build
   at least one `class="caveat"`/`"gloss"`/`"means"` literal this way. So
   the second scan looks at every string literal and f-string static
   segment in analysis/*.py (skipping docstrings) and, independently of any
   variable name, flags one that both carries one of those three markers
   AND a bare digit run - catching a count hardcoded directly into the
   rendered text rather than routed through a named constant.
   chat.py's "~37k cached tokens" note is unaffected by either scan: it is
   a measured, documented constant (`COST_PER_CALL`'s own comment) describing
   Anthropic's system-prompt overhead, not a census measurement that could
   drift out of sync with a fixture set, and the literal that carries the
   digits is never itself the caveat/gloss/means-classed div (that div is
   built one call away, wrapping the ALREADY-substituted value) - see
   `test_chat_cost_note_is_not_a_caveat_gloss_literal` below, which pins
   that exemption is structural rather than assumed.

A `{placeholder}` (or an f-string's `{expr}` segment) is fine - that's a
value substituted at render time from a live query; a bare digit run in the
literal text itself is not.

Two narrow, explicit exceptions, because a blanket "no digit run" ban has
false positives that are not counts:
- A calendar date (`\\d{2}-\\d{2}`) - no caveat/gloss currently embeds one
  (D51 removed the one that did, watch_reader's hardcoded "since 08-10"
  coppertruth.net example, in favour of a derived caveat), but a future
  named, already-approved worked example may need to.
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


# --- D43: the same guard, over inline literals with no named constant -------

_MARKERS = ('class="caveat', 'class="gloss', 'class="means')


def _docstring_ids(tree):
    """id() of every Constant node that is a docstring (the first statement
    of a module/function/class body) - excluded from the inline scan below,
    since a docstring's prose is never rendered to a page."""
    ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    ids.add(id(val))
    return ids


def _parent_map(tree):
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    return parents


def _inline_literals(tree):
    """One (lineno, static_text) pair per logical string literal in `tree` -
    for an f-string, the FormattedValue (`{expr}`) segments are dropped and
    only the static Constant segments are concatenated, the same treatment
    `{placeholder}` gets below for a plain `.format()` string. A Constant
    that is itself a sub-part of an already-yielded JoinedStr, or that is a
    docstring, is skipped so it is never counted twice or flagged as
    rendered prose."""
    docs = _docstring_ids(tree)
    parents = _parent_map(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            parts = [v for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            if any(id(p) in docs for p in parts):
                continue
            yield node.lineno, "".join(p.value for p in parts)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in docs or isinstance(parents.get(node), ast.JoinedStr):
                continue
            yield node.lineno, node.value


def _inline_caveat_gloss_literals(source_text):
    tree = ast.parse(source_text)
    for lineno, text in _inline_literals(tree):
        if any(marker in text for marker in _MARKERS):
            yield lineno, text


def _digit_run_offenders(text):
    stripped = _PLACEHOLDER_RE.sub("", text)
    stripped = _DATE_RE.sub("", stripped)
    return [run for run in _DIGIT_RUN_RE.findall(stripped) if run not in _ALLOWED_NUMERIC_TOKENS]


def test_no_hardcoded_counts_in_inline_caveat_gloss_literals():
    offenders = []
    for fname in sorted(os.listdir(ANALYSIS_DIR)):
        if not fname.endswith(".py"):
            continue
        path = os.path.join(ANALYSIS_DIR, fname)
        with open(path) as f:
            source = f.read()
        for lineno, text in _inline_caveat_gloss_literals(source):
            digit_runs = _digit_run_offenders(text)
            if digit_runs:
                offenders.append((fname, lineno, digit_runs, text[:160]))
    assert not offenders, (
        "hardcoded count(s) found in an inline caveat/gloss/means literal "
        f"with no named constant to catch it under the other scan: {offenders}"
    )


def test_the_inline_scan_actually_finds_something_when_a_count_is_reintroduced():
    # Same defect-class proof as test_the_scan_actually_finds_something_
    # when_a_count_is_reintroduced above, for the inline-literal path: this
    # exact shape (a bare f-string built at a call site, never assigned to a
    # CAVEAT/GLOSS/MEANING-named variable) is what made D24's original scan
    # blind to the five sites the round-2 audit found.
    source = (
        "def render(n):\n"
        "    return f'<div class=\"caveat\">1,479 IP-keyed hosts, {n} of them open.</div>'\n"
    )
    offenders = []
    for lineno, text in _inline_caveat_gloss_literals(source):
        offenders.extend(_digit_run_offenders(text))
    assert offenders == ["479"]


def test_the_inline_scan_ignores_a_docstring_that_happens_to_mention_the_marker():
    # cards.py:first_use_gloss's own docstring literally contains
    # 'class="gloss"' and a digit run ('36's line reference) - proof the
    # docstring exclusion is load-bearing, not incidental, by reproducing
    # that exact shape as a minimal fixture.
    source = (
        "def f(value):\n"
        '    """<span class="gloss"> appended the 36th time."""\n'
        "    return value\n"
    )
    assert list(_inline_caveat_gloss_literals(source)) == []


def test_chat_cost_note_is_not_a_caveat_gloss_literal():
    # Pins the exemption claimed in this module's own docstring: chat.py's
    # "~37k cached tokens" literal never itself carries a caveat/gloss/means
    # marker (the div that wraps the rendered cost note is a separate
    # literal, built one call away, after the value has already been
    # substituted in) - so it is exempt by construction, not by omission.
    path = os.path.join(ANALYSIS_DIR, "chat.py")
    with open(path) as f:
        source = f.read()
    assert "37k" in source  # sanity: the literal this test is about still exists
    for _lineno, text in _inline_caveat_gloss_literals(source):
        assert "37k" not in text


def test_the_inline_scan_found_at_least_one_real_site():
    # Confirms the AST walk matches real production code, not just the
    # injected fixtures above - i.e. it isn't vacuously empty on this repo.
    total = 0
    for fname in sorted(os.listdir(ANALYSIS_DIR)):
        if not fname.endswith(".py"):
            continue
        path = os.path.join(ANALYSIS_DIR, fname)
        with open(path) as f:
            source = f.read()
        total += len(list(_inline_caveat_gloss_literals(source)))
    assert total >= 5


# --- D55: the scan's own blind spots - cards.py's caveat= wrapper and headings ---
#
# Both scans above look for a class="caveat"/"gloss"/"means" MARKER inside
# the literal text itself. cards.py's own render_card wraps a caveat=/
# gloss=/meaning=/details_note= argument in that div AFTER it receives the
# value - the literal at the CALL SITE never carries the marker. And a
# heading is REQUIRED to carry a digit (cards.py's own findings-led rule,
# enforced by _check_visible_text) but the scan never looked at heading text
# either. A count hardcoded straight into either, with no CAVEAT-named
# variable and no marker, was invisible to both scans above. Scan (3): walk
# every render_card(...) call and inspect its heading/caveat/gloss/meaning/
# details_note literals directly - inline, or a Name traced back to its
# nearest assignment in the same function.

_RENDER_CARD_TEXT_KWARGS = ("caveat", "gloss", "meaning", "details_note")


def _call_dotted_name(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _is_render_card_call(node):
    if not isinstance(node, ast.Call):
        return False
    dotted = _call_dotted_name(node.func)
    return dotted is not None and dotted.rsplit(".", 1)[-1] == "render_card"


def _literal_texts(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, ast.JoinedStr):
        parts = [v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
        yield "".join(parts)


def _render_card_text_arguments(func_node):
    """(label, value_node) for the heading (1st positional argument) and
    each of caveat=/gloss=/meaning=/details_note= on every render_card(...)
    call inside `func_node`, PLUS (RV12) the same-named keys of any
    `return {...}` dict literal in `func_node` - a payload-builder function
    (e.g. `funnel._paas_zone_payload`) returns exactly this shape instead of
    calling render_card directly, and its caller assembles the call one
    function away; a hardcoded count in the dict's own "heading"/"caveat"/
    etc. value is exactly as real a defect as one in a keyword argument. A
    Name value is traced back to its nearest preceding assignment IN THIS
    SAME FUNCTION either way."""
    assignments = {}
    for node in ast.walk(func_node):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assignments[target.id] = node.value
        elif _is_render_card_call(node):
            candidates = []
            if node.args:
                candidates.append(("heading", node.args[0]))
            for kw in node.keywords:
                if kw.arg in _RENDER_CARD_TEXT_KWARGS:
                    candidates.append((kw.arg, kw.value))
            for label, value_node in candidates:
                if isinstance(value_node, ast.Name):
                    value_node = assignments.get(value_node.id)
                if value_node is not None:
                    yield label, value_node
        elif isinstance(node, ast.Dict):
            for key_node, value_node in zip(node.keys, node.values):
                if not (isinstance(key_node, ast.Constant) and isinstance(key_node.value, str)):
                    continue
                if key_node.value != "heading" and key_node.value not in _RENDER_CARD_TEXT_KWARGS:
                    continue
                if isinstance(value_node, ast.Name):
                    value_node = assignments.get(value_node.id)
                if value_node is not None:
                    yield key_node.value, value_node


def _render_card_text_literals(source_text):
    tree = ast.parse(source_text)
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for label, value_node in _render_card_text_arguments(func):
            for text in _literal_texts(value_node):
                yield func.name, label, text


def test_no_hardcoded_counts_in_render_card_heading_or_caveat_kwargs():
    offenders = []
    for fname in sorted(os.listdir(ANALYSIS_DIR)):
        if not fname.endswith(".py"):
            continue
        path = os.path.join(ANALYSIS_DIR, fname)
        with open(path) as f:
            source = f.read()
        for func_name, label, text in _render_card_text_literals(source):
            digit_runs = _digit_run_offenders(text)
            if digit_runs:
                offenders.append((fname, func_name, label, digit_runs, text[:160]))
    assert not offenders, (
        "hardcoded count(s) found in a render_card heading/caveat/gloss/"
        f"meaning/details_note argument - the wrapper-argument blind spot the "
        f"other two scans in this module cannot see: {offenders}"
    )


def test_the_render_card_kwarg_scan_actually_finds_something_when_reintroduced():
    # D55's own blind spot, reproduced: a `caveat` built with NO CAVEAT-
    # matching name (call it `note`) and NO class="caveat" marker at all -
    # invisible to both scans above, since cards.py's render_card is what
    # wraps it in that div, one call away from this literal.
    source = (
        "def _card_html(conn):\n"
        "    note = '1,479 IP-keyed hosts are kept, never dropped.'\n"
        "    return cards.render_card(heading, meaning, card, caveat=note)\n"
    )
    offenders = []
    for _func_name, _label, text in _render_card_text_literals(source):
        offenders.extend(_digit_run_offenders(text))
    assert offenders == ["479"]


def test_the_render_card_kwarg_scan_catches_a_hardcoded_heading():
    # Headings are REQUIRED to carry a digit (cards.py's findings-led rule)
    # - exactly what makes a hardcoded one dangerous: it looks like every
    # other correct heading, and neither scan above ever inspected heading
    # text at all.
    source = (
        "def _card_html(conn):\n"
        "    return cards.render_card('1,479 hosts are IP-keyed', meaning, card)\n"
    )
    offenders = []
    for _func_name, _label, text in _render_card_text_literals(source):
        offenders.extend(_digit_run_offenders(text))
    assert offenders == ["479"]


def test_the_render_card_kwarg_scan_permits_a_placeholder_only_literal():
    source = (
        "def _card_html(conn, total):\n"
        "    return cards.render_card(f'{total:,} targets answered', meaning, card)\n"
    )
    offenders = []
    for _func_name, _label, text in _render_card_text_literals(source):
        offenders.extend(_digit_run_offenders(text))
    assert offenders == []


def test_the_render_card_kwarg_scan_found_at_least_one_real_site():
    # Confirms the AST walk matches real production code (funnel.py's
    # evidence-tier card passes exactly this shape: `caveat=caveat`, a Name
    # traced back to an f-string assignment) - not just the injected
    # fixtures above.
    total = 0
    for fname in sorted(os.listdir(ANALYSIS_DIR)):
        if not fname.endswith(".py"):
            continue
        with open(os.path.join(ANALYSIS_DIR, fname)) as f:
            source = f.read()
        total += len(list(_render_card_text_literals(source)))
    assert total >= 5
