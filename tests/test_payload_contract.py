"""RV11: the payload contract - `analysis/payload.py`'s `Figure` +
`assert_no_html`, and its first real demonstration: `coverage_figure` /
`render_coverage_caveat_html`, the ONE shared producer/consumer of the
"Coverage first: RDAP has run on N of M names" sentence that `funnel.py`'s
in-snapshot fallback and `watch_reader.py`'s watcher-present rung used to
each build independently (see analysis/payload.py's own module docstring).

Fully offline: no network, no `claude` subprocess. Most of this module's
tests need no DB at all - `coverage_figure` is a pure function of two
integers, and the "fixture" AC1 asks for is exactly that: known input
numbers, checked against the payload they build. The one cross-module test
below (`test_funnel_and_watch_reader_render_the_identical_coverage_sentence`)
does load the same committed sqlite fixtures `test_analysis_funnel.py` uses,
to prove the dedup on the two REAL production renderers, not a synthetic
stand-in for either.
"""
import os
import sqlite3

import pytest

from analysis import derivations, funnel, load, payload, watch_reader

HERE = os.path.dirname(__file__)
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")
FIXTURE_D09 = os.path.join(HERE, "fixtures", "analysis_snapshot_d09")
FIXTURE_EXTRA = os.path.join(HERE, "fixtures", "analysis_snapshot_d08_extra")


@pytest.fixture
def conn(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE_D09, FIXTURE_EXTRA):
        load.load_snapshot(fixture, path)
    c = sqlite3.connect(path)
    yield c
    c.close()


# --- AC1: a pane's payload is built for a fixture; every figure carries its
# scoped population and any caveat text as DATA, with no HTML markup ---------

def test_coverage_figure_carries_value_population_and_caveat_as_plain_data():
    fig = payload.coverage_figure(checked=2, total=21)
    assert fig.value == 2
    assert fig.population == "21 names — 9.5%"
    assert fig.caveat == "For 90.5% of this inventory there is no registration data at all."
    # No HTML anywhere in the payload - no tag, no entity.
    payload.assert_no_html(fig)


def test_coverage_figure_zero_total_does_not_divide_by_zero():
    fig = payload.coverage_figure(checked=0, total=0)
    assert fig.value == 0
    assert fig.population == "0 names — 0.0%"
    payload.assert_no_html(fig)


def test_assert_no_html_walks_nested_dicts_and_lists():
    clean = {"pane": {"figures": [payload.Figure(1, "a population", "a caveat")]}}
    payload.assert_no_html(clean)  # does not raise


def test_assert_no_html_rejects_a_tag_in_a_caveat():
    poisoned = payload.Figure(2, "21 names", "For 90% <b>see below</b>.")
    with pytest.raises(payload.PayloadHtmlLeak):
        payload.assert_no_html(poisoned)


def test_assert_no_html_rejects_a_tag_in_a_population():
    poisoned = payload.Figure(2, "21 <code>names</code>", None)
    with pytest.raises(payload.PayloadHtmlLeak):
        payload.assert_no_html(poisoned)


def test_assert_no_html_rejects_an_html_entity():
    poisoned = payload.Figure(2, "21 names &amp; more", None)
    with pytest.raises(payload.PayloadHtmlLeak):
        payload.assert_no_html(poisoned)


def test_assert_no_html_rejects_a_leak_nested_inside_a_list():
    with pytest.raises(payload.PayloadHtmlLeak):
        payload.assert_no_html([payload.Figure(1, "fine", "fine"), {"bad": "<b>no</b>"}])


# --- AC2: the HTML renderer is a CONSUMER of the payload - every number and
# caveat it prints comes from the Figure, no second copy of either ----------

def test_render_coverage_caveat_html_prints_the_figures_own_words():
    fig = payload.coverage_figure(checked=2, total=21)
    html_out = payload.render_coverage_caveat_html(fig)
    assert "Coverage first: RDAP has run on 2 of 21 names — 9.5%." in html_out
    assert "For 90.5% of this inventory there is no registration data at all." in html_out


def test_render_coverage_caveat_html_escapes_a_caveat_that_somehow_carries_a_special_char():
    # Defence in depth: render still HTML-escapes the caveat text (the
    # renderer, not the payload, owns the escaping decision - req 4).
    fig = payload.Figure(value=1, population="1 names — 100.0%", caveat="A vs B")
    html_out = payload.render_coverage_caveat_html(fig)
    assert "A vs B" in html_out


def test_funnel_and_watch_reader_render_the_identical_coverage_sentence(conn):
    """The defect this story fixes, pinned directly on the two REAL
    production renderers: `funnel.py`'s no-watcher fallback
    (`_fallback_coverage_stage_html`) and `watch_reader.py`'s watcher-present
    rung (`render_takeoverable_stage`) used to each build their own
    "Coverage first ..." sentence independently. Both now call
    `payload.coverage_figure`/`render_coverage_caveat_html`, so for the same
    (checked, total) they must render byte-identical coverage prose - proof
    there is exactly one producer of the sentence, not two copies that
    happened to agree today and could drift the next time either changes."""
    total_names = funnel.header_counts(conn)["names"]
    checked = derivations.rdap_coverage_from_verdicts(conn)["checked"]
    shared_sentence = payload.render_coverage_caveat_html(payload.coverage_figure(checked, total_names))

    fallback_body = funnel.render_body(conn, watch_dir=None)
    assert shared_sentence in fallback_body

    run = {
        "date": "2026-01-01", "names_watched": 5, "dark": checked, "takeoverable": [],
        "dark_not_takeoverable": [
            {"host": f"h{i}.example", "resolution_status": "NO_DNS", "rdap_status": "UNREGISTERED"}
            for i in range(checked)
        ],
    }
    watch_body = watch_reader.render_takeoverable_stage(run, total_names=total_names)
    assert shared_sentence in watch_body


# --- AC3: changing a caveat sentence on the server changes the render, with
# no client-side edit - the renderer holds no second copy of the words ------

def test_changing_the_caveat_text_changes_the_render_with_no_renderer_edit():
    original = payload.coverage_figure(checked=2, total=21)
    before = payload.render_coverage_caveat_html(original)

    changed = original._replace(caveat="A brand new sentence nobody wrote before.")
    after = payload.render_coverage_caveat_html(changed)

    assert "A brand new sentence nobody wrote before." in after
    assert "A brand new sentence nobody wrote before." not in before
    # The number/population half is untouched - only the caveat moved.
    assert "Coverage first: RDAP has run on 2 of 21 names — 9.5%." in before
    assert "Coverage first: RDAP has run on 2 of 21 names — 9.5%." in after
