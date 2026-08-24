"""D14: watch/<date>.json reader - coverage headline, single takeoverable
count, provenance filter, checked_at ABSENT handling.

Fully offline: reads fixture JSON files from tests/fixtures/watch/, opens no
socket, no DB connection, and computes no takeover verdict of its own.
"""
import inspect
import os

from analysis import watch_reader

HERE = os.path.dirname(__file__)
WATCH_DIR = os.path.join(HERE, "fixtures", "watch")
WATCH_OVERSTATEMENT_DIR = os.path.join(HERE, "fixtures", "watch_overstatement")


# --- discovery + selection ----------------------------------------------------

def test_discover_dates_finds_both_fixture_runs_ascending():
    assert watch_reader.discover_dates(WATCH_DIR) == ["2026-08-16", "2026-08-17"]


def test_load_run_defaults_to_the_newest_date():
    run = watch_reader.load_run(WATCH_DIR)
    assert run["date"] == "2026-08-17"
    assert run["names_watched"] == 120


def test_a_second_dated_file_is_selectable():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    assert run["date"] == "2026-08-16"
    assert run["names_watched"] == 100


def test_missing_watch_dir_raises_clearly(tmp_path):
    try:
        watch_reader.load_run(str(tmp_path / "empty"))
        assert False, "expected FileNotFoundError"
    except FileNotFoundError:
        pass


# --- checked_at: ABSENT, never the file's own date -----------------------------

def test_row_without_checked_at_renders_absent_not_the_file_date():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    row = next(r for r in watch_reader.all_dark_rows(run) if r["host"] == "old-registered.example")
    assert "checked_at" not in row
    assert watch_reader.checked_at_cell(row) == "ABSENT"
    assert watch_reader.checked_at_cell(row) != run["date"]


def test_row_with_checked_at_renders_it_verbatim():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    row = next(r for r in watch_reader.all_dark_rows(run) if r["host"] == "old-gone.example")
    assert watch_reader.checked_at_cell(row) == "2026-08-16T00:00:00Z"


# --- dark_not_takeoverable is retained, never discarded ------------------------

def test_all_dark_rows_includes_both_takeoverable_and_judged_not():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    hosts = {r["host"] for r in watch_reader.all_dark_rows(run)}
    assert hosts == {"old-gone.example", "old-stale.example", "old-registered.example"}


# --- rendering: counts, coverage, caveat, provenance filter --------------------

def test_render_shows_the_takeoverable_count_and_watched_total():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    assert "1</a> <small>of 3 dark names judged · 100 watched</small><" in body


def test_render_states_coverage_as_a_first_class_number():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    # 2 of the 3 dark rows carry an rdap_status; the third has none.
    assert "RDAP has run on 2 of 1,000 names" in body


def test_overstatement_caveat_absent_when_no_row_has_the_shape():
    # D51: the caveat is DERIVED, not hardcoded - every row in the 2026-08-16
    # fixture is one of the three wide-dark statuses (NO_DNS/DEAD_A_RECORD),
    # so no row has the "takeoverable yet not dark" shape and nothing renders.
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    assert "overstates what is actionable" not in body
    assert "<div class=\"big\">" in body


def test_overstatement_caveat_derived_when_a_row_has_the_shape():
    # revived.example: verdict.takeoverable=True, resolution_status
    # ALIVE_NOT_MCP - not one of the three wide-dark reasons - the shape
    # the caveat exists to catch, named here rather than a fixed example.
    run = watch_reader.load_run(WATCH_OVERSTATEMENT_DIR, date="2026-08-19")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    stage_start = body.index('<div class="stage">')
    stage_end = body.index("</div></div></div>") + len("</div></div></div>")
    stage_html = body[stage_start:stage_end]
    assert "overstates what is actionable" in stage_html
    assert "revived.example" in stage_html
    assert "<div class=\"big\">" in stage_html


# --- RV06: misleading-number caveats collapse beside the count they
# qualify, even on the watcher-present path (the "Coverage first" sentence
# itself is EXEMPT per D51 and stays open) ---------------------------------

def test_overstatement_and_precedence_caveats_collapse_beside_the_count():
    run = watch_reader.load_run(WATCH_OVERSTATEMENT_DIR, date="2026-08-19")
    body = watch_reader.render_takeoverable_stage(
        run, total_names=1000, verdicts_fallback={"checked": 5})
    assert "<div class=\"caveat danger\">" in body
    assert '<details class="caveat">' in body
    before_summary, rest = body.split("<summary>", 1)
    summary, after_summary = rest.split("</summary>", 1)
    assert "figure above doesn't show" in summary
    assert "overstates what is actionable" not in before_summary
    assert "overstates what is actionable" in after_summary
    assert "takes precedence" in after_summary
    # The coverage-first sentence names this rung's own population and is
    # EXEMPT (D51) - it must stay outside the collapsed <details>.
    assert "Coverage first" in before_summary


def test_no_extra_details_rendered_when_neither_caveat_applies():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    assert '<details class="caveat">' not in body


def test_takeoverable_count_links_to_the_filtered_targets_view():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    assert '<a href="/targets?takeover=takeoverable">1</a>' in body


def test_provenance_filter_narrows_the_table_not_the_headline():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    unfiltered = watch_reader.render_takeoverable_stage(run, total_names=1000)
    filtered = watch_reader.render_takeoverable_stage(
        run, total_names=1000, provenance="PUBLISHED_LISTING")

    # Headline count is identical regardless of the filter.
    assert "1</a> <small>of 3 dark names judged · 100 watched</small><" in unfiltered
    assert "1</a> <small>of 3 dark names judged · 100 watched</small><" in filtered

    # The table narrows: only the PUBLISHED_LISTING row survives.
    assert "old-gone.example" in filtered
    assert "old-stale.example" not in filtered
    assert "old-registered.example" not in filtered
    # Unfiltered table carries all three.
    assert "old-gone.example" in unfiltered
    assert "old-stale.example" in unfiltered
    assert "old-registered.example" in unfiltered


# --- RV03: this page's own provenance filter is a different control from
# targets.py's - it must keep rendering unconditionally, even on a run
# where every dark row shares the same provenance, unlike the targets
# table axis RV03 makes conditional on the census having >=2 distinct values.

def test_provenance_filter_still_renders_unconditionally_with_one_distinct_value():
    run = {
        "date": "2026-08-20", "names_watched": 10, "dark": 1,
        "sources": {"solo.example": ["run"]},
        "takeoverable": [
            {"host": "solo.example", "resolution_status": "NO_DNS", "rdap_status": "UNREGISTERED",
             "verdict": {"takeoverable": True, "method": "RDAP_UNREGISTERED", "platform": None,
                         "confidence": "high", "review": False},
             "provenance": "PUBLISHED_LISTING", "checked_at": "2026-08-20T00:00:00Z"},
        ],
        "dark_not_takeoverable": [],
    }
    assert watch_reader.provenance_options(run) == ["PUBLISHED_LISTING"]
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    assert 'name="provenance"' in body


def test_provenance_options_includes_absent_for_rows_missing_it():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    assert watch_reader.provenance_options(run) == [
        "ABSENT", "PUBLISHED_LISTING", "SCANNER_PTR_LABEL",
    ]


def test_render_lists_the_absent_checked_at_row_in_the_table():
    run = watch_reader.load_run(WATCH_DIR, date="2026-08-16")
    body = watch_reader.render_takeoverable_stage(run, total_names=1000)
    assert "<td>ABSENT</td></tr>" in body


# --- detection-only / no network -----------------------------------------------

def test_module_calls_nothing_from_s4_takeover_and_opens_no_socket():
    import ast

    tree = ast.parse(inspect.getsource(watch_reader))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(n.name for n in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    forbidden = {"s4_takeover", "socket", "httpx", "subprocess", "sqlite3", "dns"}
    assert not (imported & forbidden), imported & forbidden
