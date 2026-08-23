import ast
import html
import os
import re
import sqlite3
from urllib.parse import parse_qsl, urlsplit

import pytest

from analysis import cards, derivations, derive, inventory, load, sql

HERE = os.path.dirname(__file__)
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_REGISTRY, path)
    load.load_snapshot(FIXTURE_WEB, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
    finally:
        conn.close()
    return path


@pytest.fixture
def conn(db_path):
    c = sqlite3.connect(db_path)
    yield c
    c.close()


def _visible_text(rendered_html):
    """Strip every tag (and therefore every attribute, including an anchor
    id) so a check against the remainder is a check against what a reader
    actually sees, never against markup."""
    return re.sub(r"<[^>]+>", " ", rendered_html)


def _extract_sql(rendered_html):
    match = re.search(r"<pre>(.*?)</pre>", rendered_html, re.DOTALL)
    assert match, "no <pre> SQL block found in rendered card"
    return html.unescape(match.group(1))


# --- structure ----------------------------------------------------------------

def test_section_has_h2_and_card_has_h3(conn):
    card = derivations.domain_shape(conn)
    card_html = cards.render_card(
        "6 distinct domain shapes seen across the union", "Shape of the hostnames probed.", card,
    )
    section_html = cards.render_section("funnel", "The funnel", "counts only", [card_html])
    assert "<h2>" in section_html
    assert "<h3>" in section_html


def test_no_topic_code_in_visible_text_but_anchor_id_may_carry_one(conn):
    card = derivations.evidence_tier_by_target(conn)
    rendered = cards.render_card(
        "2,113 targets answered HTTP but showed no MCP",
        "A scanner saw a marker, not a server.",
        card,
        anchor="T-F",
    )
    assert 'id="T-F"' in rendered
    assert not re.search(r"\bT-[A-Z]\b", _visible_text(rendered))


def test_d_family_story_id_in_visible_text_is_rejected():
    # D57: the guard only ever matched the old T-family (T-A..T-J, T1..T25) -
    # this layer's own D-family story ids (prd.json's D01..D58) are exactly
    # as meaningless to a reader without prd.json open, and were never
    # covered.
    with pytest.raises(ValueError):
        cards.assert_no_topic_codes("Fixed in D57 - see the story for detail.")
    with pytest.raises(ValueError):
        cards.assert_no_topic_codes("Landed as part of D01.")
    # A bare "D" followed by anything that isn't exactly two digits must not
    # false-positive on ordinary prose or codes from another axis.
    cards.assert_no_topic_codes("D is the fourth letter.")
    cards.assert_no_topic_codes("HTTP/1.1 and D057 are not story ids.")


def test_topic_code_in_caveat_is_rejected(conn):
    card = derivations.evidence_tier_by_target(conn)
    with pytest.raises(ValueError):
        cards.render_card(
            "2,113 targets answered HTTP but showed no MCP",
            "A scanner saw a marker, not a server.",
            card,
            caveat="See T-A for background.",
        )


def test_topic_code_in_followups_is_rejected(conn):
    card = derivations.evidence_tier_by_target(conn)
    with pytest.raises(ValueError):
        cards.render_card(
            "2,113 targets answered HTTP but showed no MCP",
            "A scanner saw a marker, not a server.",
            card,
            followups=["Related to T-B?"],
        )


def test_topic_code_in_gloss_value_is_rejected():
    fake = derivations.Card(
        ("mcp_state", "host"), [("MCP_AUTH_PROTECTED", "a.example")], "SELECT 1",
    )
    with pytest.raises(ValueError):
        cards.render_card(
            "1 host confirmed MCP",
            "One host confirmed MCP.",
            fake,
            gloss={"mcp_state": {"MCP_AUTH_PROTECTED": "see T-A for background"}},
        )


def test_topic_code_in_partition_label_is_rejected():
    fake = derivations.Card(("bucket", "count"), [("a", 3)], "SELECT 1")
    with pytest.raises(ValueError):
        cards.render_card(
            "3 items in the fake bucket",
            "A synthetic card used only to prove the gap check.",
            fake,
            partition=cards.PartitionSpec(column="count", expected_total=3, label="See T-C for reasoning"),
        )


def test_topic_code_in_headers_override_is_rejected(conn):
    card = derivations.domain_shape(conn)
    with pytest.raises(ValueError):
        cards.render_card(
            "13 hostnames split across 5 domain shapes",
            "Shape of the hostnames probed.",
            card,
            headers=["T-Z bucket", "count"],
        )


def test_t_number_style_code_in_visible_text_is_rejected():
    fake = derivations.Card(("bucket", "count"), [("a", 3)], "SELECT 1")
    with pytest.raises(ValueError):
        cards.render_card(
            "3 items in the fake bucket",
            "See T12 for background.",
            fake,
        )


def test_t_number_outside_the_recorded_range_is_not_flagged(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes, per issue T26",
        "Shape of the hostnames probed.",
        card,
    )
    assert "T26" in rendered


def test_topic_code_in_section_title_is_rejected():
    with pytest.raises(ValueError):
        cards.render_section("funnel", "See T-A for background", None, ['<div class="card"></div>'])


def test_topic_code_in_section_subtitle_is_rejected():
    with pytest.raises(ValueError):
        cards.render_section("funnel", "The funnel", "See T-B for background", ['<div class="card"></div>'])


# --- heading must name the number ----------------------------------------------

def test_heading_without_a_number_is_rejected(conn):
    card = derivations.domain_shape(conn)
    with pytest.raises(ValueError):
        cards.render_card("Domain shape by class", "Shape of the hostnames probed.", card)


def test_heading_with_a_number_renders(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes", "Shape of the hostnames probed.", card,
    )
    assert re.search(r"\d", rendered.split("</h3>")[0])


# --- the SQL rendered is the SQL that produced the rows ------------------------

def test_rendered_sql_reproduces_the_cards_rows_via_d05(conn, db_path):
    card = derivations.evidence_tier_by_target(conn)
    rendered = cards.render_card(
        "2,113 targets answered HTTP but showed no MCP",
        "A scanner saw a marker, not a server.",
        card,
        numeric_columns={"targets"},
    )
    extracted_sql = _extract_sql(rendered)
    assert extracted_sql == card.sql
    result = sql.run_sql(extracted_sql, db_path=db_path)
    assert result.columns == card.columns
    assert list(result.rows) == list(card.rows)


# --- partition sum ---------------------------------------------------------------

def test_partition_card_renders_a_visible_total_row_matching_the_sum(conn):
    card = derivations.evidence_tier_by_target(conn)
    total = sum(row[-1] for row in card.rows)
    rendered = cards.render_card(
        "2,113 targets answered HTTP but showed no MCP",
        "A scanner saw a marker, not a server.",
        card,
        numeric_columns={"targets"},
        partition=cards.PartitionSpec(column="targets", expected_total=total, label="Highest tier per target"),
    )
    assert "<tfoot>" in rendered
    tfoot = re.search(r"<tfoot>.*?</tfoot>", rendered, re.DOTALL).group(0)
    assert f">{total}<" in tfoot


def test_partition_card_with_an_injected_gap_fails_naming_the_card():
    fake = derivations.Card(("bucket", "count"), [("a", 1), ("b", 2)], "SELECT 1")
    with pytest.raises(cards.PartitionMismatch) as excinfo:
        cards.render_card(
            "3 items in the fake bucket",
            "A synthetic card used only to prove the gap check.",
            fake,
            partition=cards.PartitionSpec(column="count", expected_total=999, label="total"),
        )
    assert "3 items in the fake bucket" in str(excinfo.value)


def test_partition_total_lands_in_its_own_column_not_the_last_one():
    # D39: the old code always put the total in the LAST column
    # (colspan=len(columns)-1) regardless of which column the partition
    # actually summed. Here the partition column ("count") is the MIDDLE of
    # three, so a correct render puts the label under "bucket" (colspan=1),
    # the total under "count", and leaves "extra" empty in the tfoot.
    fake = derivations.Card(("bucket", "count", "extra"), [("a", 1), ("b", 2)], "SELECT 1")
    rendered = cards.render_card(
        "3 items in the fake bucket",
        "A synthetic card used only to prove the alignment fix.",
        fake,
        numeric_columns={"count"},
        partition=cards.PartitionSpec(column="count", expected_total=3, label="Total"),
    )
    tfoot = re.search(r"<tfoot>.*?</tfoot>", rendered, re.DOTALL).group(0)
    assert tfoot == (
        '<tfoot><tr><td colspan="1">Total</td><td class="n">3</td><td></td></tr></tfoot>'
    )


# --- caveat placement / overstatement variant -----------------------------------

def test_overstatement_caveat_renders_adjacent_to_the_number_not_as_a_footnote(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes",
        "Shape of the hostnames probed.",
        card,
        caveat="This overstates what is actionable.",
        overstate=True,
        followups=["Why does this overstate?"],
    )
    assert '<div class="caveat danger">' in rendered
    table_end = rendered.index("</table>")
    caveat_pos = rendered.index('<div class="caveat danger">')
    details_pos = rendered.index("<details>")
    followups_pos = rendered.index('<div class="followups">')
    assert table_end < caveat_pos < details_pos < followups_pos


def test_plain_caveat_has_no_danger_class(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes",
        "Shape of the hostnames probed.",
        card,
        caveat="A zero here means never looked, not empty.",
    )
    assert '<div class="caveat">' in rendered
    assert "danger" not in rendered


# --- gloss on first use ----------------------------------------------------------

def test_enum_value_glossed_only_on_first_use():
    fake = derivations.Card(
        ("mcp_state", "host"),
        [("MCP_AUTH_PROTECTED", "a.example"), ("MCP_AUTH_PROTECTED", "b.example")],
        "SELECT 1",
    )
    rendered = cards.render_card(
        "2 hosts confirmed MCP, gated behind auth",
        "Two hosts confirmed MCP, both behind auth.",
        fake,
        gloss={"mcp_state": {"MCP_AUTH_PROTECTED": "confirmed MCP, behind auth"}},
    )
    assert rendered.count("confirmed MCP, behind auth") == 1
    assert rendered.count("MCP_AUTH_PROTECTED") == 2


# --- D17: follow-up links pre-seed the chat with the question + this card's SQL ---

def test_followup_renders_as_a_link_carrying_the_question_text(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes",
        "Shape of the hostnames probed.",
        card,
        followups=["Why are PaaS tenants so common here?"],
    )
    match = re.search(r'<a href="([^"]+)">([^<]+)</a>', rendered)
    assert match, "no follow-up link found"
    assert html.unescape(match.group(2)) == "Why are PaaS tenants so common here?"


def test_followup_link_pre_seeds_the_chat_with_the_question_and_the_cards_sql(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes",
        "Shape of the hostnames probed.",
        card,
        followups=["Why are PaaS tenants so common here?"],
    )
    href = re.search(r'<a href="([^"]+)">', rendered).group(1)
    split = urlsplit(html.unescape(href))
    assert split.path == "/drill"
    params = dict(parse_qsl(split.query))
    assert params["q"] == "Why are PaaS tenants so common here?"
    assert params["sql"] == card.sql


def test_card_with_no_followups_renders_no_followups_section(conn):
    card = derivations.domain_shape(conn)
    rendered = cards.render_card(
        "13 hostnames split across 5 domain shapes",
        "Shape of the hostnames probed.",
        card,
    )
    assert "followups" not in rendered
    assert "Ask about this" not in rendered


# --- D21: every route imports cards.py and hand-rolls no card of its own --------

_ROUTE_MODULES = ("funnel.py", "runs.py", "diff.py", "retractions.py", "targets.py")


def test_every_route_module_imports_cards_and_never_hand_rolls_class_card():
    analysis_dir = os.path.join(os.path.dirname(HERE), "analysis")
    for filename in _ROUTE_MODULES:
        path = os.path.join(analysis_dir, filename)
        with open(path) as f:
            source = f.read()
        tree = ast.parse(source)
        imports_cards = any(
            isinstance(node, ast.ImportFrom) and node.level == 1 and node.module in (None, "")
            and any(alias.name == "cards" for alias in node.names)
            for node in ast.walk(tree)
        )
        assert imports_cards, f"{filename} does not import cards"
        assert 'class="card"' not in source, f"{filename} hand-rolls class=\"card\""


# --- source-level guard -----------------------------------------------------------

def test_cards_opens_no_path_and_no_network():
    path = os.path.join(os.path.dirname(HERE), "analysis", "cards.py")
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            assert name != "open", "cards.py must not open files"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in ("socket", "httpx", "requests", "urllib", "subprocess", "sqlite3")
        if isinstance(node, ast.ImportFrom):
            assert node.module not in ("socket", "httpx", "requests", "urllib", "subprocess", "sqlite3")


# --- D55: no PartitionSpec may check itself -----------------------------------
#
# `cards._render_table`'s partition check sums the SAME `card.rows` the
# PartitionSpec's `expected_total` was given by the caller - so if a caller
# derives that `expected_total` from those same rows (`sum(row[idx] for row
# in card.rows)`), both sides of the comparison move together and the check
# can never fail for any data. This is exactly what funnel.py's evidence-tier
# card did (`total = sum(row[-1] for row in card.rows)`, then
# `PartitionSpec(expected_total=total, ...)`) until this story fixed it to
# query the total independently (`derivations.evidence_tier_target_total`).
# This is the generic, structural form of that one fix: it walks every
# `render_card(...)` call in analysis/*.py and fails if any PartitionSpec's
# `expected_total` traces back to a `sum(...)` over the SAME name passed as
# that call's own `card` argument.

ANALYSIS_DIR = os.path.join(os.path.dirname(HERE), "analysis")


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


def _card_arg_name(call):
    """The Name bound to the `card` argument (3rd positional, or the
    `card=` keyword) - None if it isn't a plain local name."""
    if len(call.args) >= 3 and isinstance(call.args[2], ast.Name):
        return call.args[2].id
    for kw in call.keywords:
        if kw.arg == "card" and isinstance(kw.value, ast.Name):
            return kw.value.id
    return None


def _partition_expected_total_name(call):
    for kw in call.keywords:
        if kw.arg != "partition" or not isinstance(kw.value, ast.Call):
            continue
        for inner_kw in kw.value.keywords:
            if inner_kw.arg == "expected_total" and isinstance(inner_kw.value, ast.Name):
                return inner_kw.value.id
    return None


def _assignment_is_tautological_sum(func_node, var_name, card_name):
    """True if `var_name = sum(<genexp> for ... in card_name.rows ...)`
    appears anywhere in `func_node` - the exact shape that makes a
    PartitionSpec's expected_total check itself."""
    for node in ast.walk(func_node):
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target = node.targets[0]
        if not (isinstance(target, ast.Name) and target.id == var_name):
            continue
        value = node.value
        if not (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "sum"):
            continue
        if not value.args or not isinstance(value.args[0], ast.GeneratorExp):
            continue
        for generator in value.args[0].generators:
            iterable = generator.iter
            if (isinstance(iterable, ast.Attribute) and iterable.attr == "rows"
                    and isinstance(iterable.value, ast.Name) and iterable.value.id == card_name):
                return True
    return False


def _tautological_partitions(source_text):
    tree = ast.parse(source_text)
    offenders = []
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for call in ast.walk(func):
            if not _is_render_card_call(call):
                continue
            card_name = _card_arg_name(call)
            total_name = _partition_expected_total_name(call)
            if not card_name or not total_name:
                continue
            if _assignment_is_tautological_sum(func, total_name, card_name):
                offenders.append((func.name, total_name, card_name))
    return offenders


def test_no_partition_expected_total_is_derived_from_its_own_rows():
    offenders = []
    for fname in sorted(os.listdir(ANALYSIS_DIR)):
        if not fname.endswith(".py"):
            continue
        with open(os.path.join(ANALYSIS_DIR, fname)) as f:
            source = f.read()
        for func_name, total_name, card_name in _tautological_partitions(source):
            offenders.append((fname, func_name, total_name, card_name))
    assert not offenders, (
        "a PartitionSpec's expected_total is derived from the same card.rows "
        f"its own partition check re-sums, so it can never fail: {offenders}"
    )


def test_the_tautology_scan_actually_finds_something_when_reintroduced():
    # Proof the scan isn't vacuous: this is exactly funnel.py's pre-fix
    # evidence-tier card shape, reproduced in a throwaway snippet.
    source = (
        "def _evidence_tier_card_html(conn):\n"
        "    card = derivations.evidence_tier_by_target(conn)\n"
        "    total = sum(row[-1] for row in card.rows)\n"
        "    return cards.render_card(\n"
        "        heading, meaning, card,\n"
        "        partition=cards.PartitionSpec(column='targets', expected_total=total, label='Total'),\n"
        "    )\n"
    )
    offenders = _tautological_partitions(source)
    assert offenders == [("_evidence_tier_card_html", "total", "card")]


def test_the_tautology_scan_permits_an_independently_queried_total():
    # paas_zone's own card (D48) and the fixed evidence-tier card both take
    # this shape: expected_total comes from a SEPARATE query, never a sum
    # over the same card's rows.
    source = (
        "def _card_html(conn):\n"
        "    card = derivations.by_target(conn)\n"
        "    total = derivations.independent_total(conn)\n"
        "    return cards.render_card(\n"
        "        heading, meaning, card,\n"
        "        partition=cards.PartitionSpec(column='targets', expected_total=total, label='Total'),\n"
        "    )\n"
    )
    assert _tautological_partitions(source) == []


def test_the_evidence_tier_cards_total_is_queried_independently(conn):
    # The real fix, pinned as a value: funnel.py's evidence-tier card total
    # must equal the independent query, and the query text itself must be
    # the dedicated derivations function - never `card.rows` summed.
    from analysis import funnel
    independent_total = derivations.evidence_tier_target_total(conn)
    card = derivations.evidence_tier_by_target(conn)
    assert sum(row[-1] for row in card.rows) == independent_total
    html_out = funnel.render_body(conn, watch_dir=None)
    assert f"{independent_total:,} targets answered HTTP but showed no MCP" in html_out


# --- D55: the generic bare-percentage guard, for the three routes that ------
# never compute a per-arm rate at all (so there is no "pooled arm" token to
# validate - the funnel's own `_assert_no_pooled_percentage` stays there) but
# must still be unable to render an unvetted '%' silently.

def test_assert_no_bare_percentage_rejects_an_unvetted_percent():
    with pytest.raises(cards.BarePercentageError):
        cards.assert_no_bare_percentage("targets", "<p>MCP_OPEN is 38.0% of the pooled arm.</p>")


def test_assert_no_bare_percentage_names_the_route_in_the_message():
    with pytest.raises(cards.BarePercentageError, match="targets:"):
        cards.assert_no_bare_percentage("targets", "<p>38.0%</p>")


def test_assert_no_bare_percentage_strips_details_text():
    # SQL shown in a collapsed <details> can contain a literal '%' (a LIKE
    # clause) - that is developer-authored query text, never a rendered rate.
    cards.assert_no_bare_percentage(
        "targets", "<details><summary>show the query</summary><pre>WHERE host LIKE '%.example'</pre></details>"
    )


def test_assert_no_bare_percentage_strips_href_percent_escapes():
    # A follow-up link's urlencoded SQL carries %3F etc - not a rendered rate.
    cards.assert_no_bare_percentage("runs", '<a href="/drill?q=host%20LIKE%20%27%25%27">follow-up</a>')


def test_assert_no_bare_percentage_permits_a_caller_vetted_pattern():
    cards.assert_no_bare_percentage(
        "runs",
        "<p>2,161 (3.3%) appear in more than one run.</p>",
        allowed_patterns=(re.compile(r"\([\d.]+%\) appear in more than one run"),),
    )


def test_assert_no_bare_percentage_still_rejects_what_the_vetted_pattern_does_not_cover():
    # The same page, but the pooled-rate text is NOT the vetted shape - the
    # guard must not treat "some allowed_patterns were given" as a licence
    # to admit every '%' on the page.
    with pytest.raises(cards.BarePercentageError):
        cards.assert_no_bare_percentage(
            "runs",
            "<p>2,161 (3.3%) appear in more than one run. Also, 38.0% of the pooled arm.</p>",
            allowed_patterns=(re.compile(r"\([\d.]+%\) appear in more than one run"),),
        )


def test_bare_percentage_guard_runs_on_targets_runs_and_drill_over_http(tmp_path, monkeypatch):
    # VERIFY AGAINST THE RENDERED BYTES: a pooled percentage smuggled into
    # each of the three non-funnel routes must turn that live route's
    # response into a 500, not render silently. /targets still runs the
    # generic `cards.assert_no_bare_percentage` (untouched by D71); /runs and
    # /drill were rewired by D71 onto funnel's OWN `_assert_no_pooled_
    # percentage`, with `loaded_arms` supplied - the injected "pooled arm" is
    # deliberately a FAKE arm name this DB never loaded (FIXTURE_A's only
    # real arm is "censys+shodan"), so it must still trip that guard's own
    # error, `FunnelPooledPercentageError`, rather than being waved through
    # as if it were a real per-arm rate.
    from analysis import runs, targets

    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(os.path.join(os.path.dirname(__file__), "fixtures", "analysis_snapshot"), db_path)
    pooled = "<p>MCP_OPEN is 38.0% of the pooled arm.</p>"

    monkeypatch.setattr(targets, "_checked_at_caveat", lambda conn: pooled)
    monkeypatch.setattr(runs, "_overlap_card_html", lambda conn: pooled)
    monkeypatch.setattr(runs, "_drill_state_card_html", lambda conn, snapshot, run_total: pooled)

    import http.client
    import threading

    from analysis import server

    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    expected_error = {
        "/targets": "BarePercentageError",
        "/runs": "FunnelPooledPercentageError",
        "/drill": "FunnelPooledPercentageError",
    }
    try:
        for path in ("/targets", "/runs", "/drill"):
            conn = http.client.HTTPConnection(*srv.server_address)
            try:
                conn.request("GET", path)
                resp = conn.getresponse()
                body = resp.read().decode("utf-8")
            finally:
                conn.close()
            assert resp.status == 500, f"{path}: expected the pooled '%' to fail the route, got {resp.status}"
            assert expected_error[path] in body, f"{path}: 500 body did not name the guard: {body}"
    finally:
        srv.shutdown()
        srv.server_close()
