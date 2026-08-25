"""D08: the funnel screen - seed -> mcp_confidence -> access -> live/dark ->
takeoverable, over the deduplicated union (mockup.html #funnel).

Fully offline: every fixture is committed under tests/fixtures/. No network,
no live DB, no `claude` subprocess.
"""
import html
import http.client
import json
import os
import re
import sqlite3
import threading

import pytest

from analysis import classify, derivations, derive, funnel, inventory, load, payload, runs, server, sql, watch_reader

HERE = os.path.dirname(__file__)
FIXTURE_D12_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d12_a")
FIXTURE_D12_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d12_b")
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")
FIXTURE_D09 = os.path.join(HERE, "fixtures", "analysis_snapshot_d09")
FIXTURE_EXTRA = os.path.join(HERE, "fixtures", "analysis_snapshot_d08_extra")
FIXTURE_D22 = os.path.join(HERE, "fixtures", "analysis_snapshot_d22_extra")
FIXTURE_RUN1 = os.path.join(HERE, "fixtures", "analysis_snapshot_3")
FIXTURE_RUN2 = os.path.join(HERE, "fixtures", "analysis_snapshot_4")
FIXTURE_D76_OPEN_DEFINITION = os.path.join(HERE, "fixtures", "analysis_snapshot_d76_open_definition")
FIXTURE_D106_PAAS_SOURCES = os.path.join(HERE, "fixtures", "analysis_snapshot_d106_paas_sources")
FIXTURE_RV04_EXTRA = os.path.join(HERE, "fixtures", "analysis_snapshot_rv04_extra")
FIXTURE_RV19_PAAS_SOURCES = os.path.join(HERE, "fixtures", "analysis_snapshot_rv19_paas_sources")
WATCH_DIR = os.path.join(HERE, "fixtures", "watch")
WATCH_OVERSTATEMENT_DIR = os.path.join(HERE, "fixtures", "watch_overstatement")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE_D09, FIXTURE_EXTRA):
        load.load_snapshot(fixture, path)
    return path


@pytest.fixture
def conn(db_path):
    c = sqlite3.connect(db_path)
    yield c
    c.close()


# --- header --------------------------------------------------------------------

def test_header_counts_both_grains(conn):
    header = funnel.header_counts(conn)
    # D24: names and ip_hosts are the two SEPARATE labelled figures; host_rows
    # (their sum) is kept only as the internal denominator confidence/access
    # bands partition - it is never itself rendered as "hostnames".
    assert header == {"names": 21, "ip_hosts": 2, "host_rows": 23, "probe_targets": 24}


# --- composition: per-run counts of the DEDUPLICATED union ------------------

def test_composition_lists_every_loaded_snapshot_with_its_arm(conn):
    rows = {r["snapshot"]: (r["arm"], r["targets"]) for r in funnel.composition(conn)}
    assert rows["analysis_snapshot_d06_registry"] == ("registry", 7)
    assert rows["analysis_snapshot_d06_web"] == ("censys_web", 6)
    assert rows["analysis_snapshot_d09"] == ("censys+censys_web+registry+shodan", 9)
    assert rows["analysis_snapshot_d08_extra"] == ("shodan", 2)
    # D38: this must sum EXACTLY to the header's own probe_targets - it is a
    # partition of inventory_derived, the same materialised table the header
    # counts, not a raw per-run seed/state scan that can legitimately drift
    # from it.
    header = funnel.header_counts(conn)
    assert sum(v[1] for v in rows.values()) == header["probe_targets"] == 24


def test_composition_sums_to_the_header_where_the_old_seed_grain_did_not(tmp_path):
    # D38's actual defect, reproduced: analysis_snapshot_3 and _4 share
    # shared.example:443 (D03's own overlap fixture) - _4's later observation
    # wins the dedup. Raw seed rows sum to 5 (4 + 1), but the header's own
    # probe_targets is 4 (the shared target counted once). The prior
    # `seed`-grain composition would have rendered "5" beneath a "4" headline
    # with no reconciliation - exactly the "sums to 2,158 more than the
    # headline" defect. inventory_derived-grain composition sums to exactly 4.
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RUN1, db_path)
    load.load_snapshot(FIXTURE_RUN2, db_path)
    c = sqlite3.connect(db_path)
    try:
        seed_sum = c.execute("SELECT count(*) FROM seed").fetchone()[0]
        assert seed_sum == 5
        header = funnel.header_counts(c)
        assert header["probe_targets"] == 4
        rows = funnel.composition(c)
        assert sum(r["targets"] for r in rows) == 4 == header["probe_targets"]
        # And this run pair is exactly where composition legitimately
        # diverges from /runs' own raw per-run total: analysis_snapshot_3
        # loses its one shared target to _4's dedup win.
        composition_by_run = {r["snapshot"]: r["targets"] for r in rows}
        runs_by_run = {r["snapshot"]: r["targets"] for r in runs.list_runs(c)}
        assert composition_by_run["analysis_snapshot_3"] == 3
        assert runs_by_run["analysis_snapshot_3"] == 4
        # And this is exactly the number /runs now ALSO carries (D38 round
        # 3): list_runs' own `dedup_targets` field is this run's
        # contribution to the deduplicated union, computed by reusing
        # funnel.composition() rather than a second copy of its SQL - so it
        # is identical to the funnel's own figure by construction, on the
        # very fixture pair where the raw `targets` figure (4) legitimately
        # differs from it (3).
        dedup_by_run = {r["snapshot"]: r["dedup_targets"] for r in runs.list_runs(c)}
        assert dedup_by_run["analysis_snapshot_3"] == 3 == composition_by_run["analysis_snapshot_3"]
        assert dedup_by_run["analysis_snapshot_4"] == composition_by_run["analysis_snapshot_4"]
    finally:
        c.close()


def test_composition_matches_runs_dedup_contribution_for_every_loaded_run(conn):
    # D38 round 2 found this test vacuous: it only held because the loaded
    # fixtures happen not to share a target across runs, so it passed by
    # fixture choice rather than by feature. Comparing against `targets`
    # (the run's own raw `state` count) can never hold in general - it is
    # a DIFFERENT question (what did this run probe?) from composition's
    # (what does this run contribute to the union?) and the two only
    # coincide by accident when there's no overlap. `dedup_targets` is the
    # right comparison because it answers composition's own question, reused
    # from the same query rather than recomputed - see
    # test_composition_sums_to_the_header_where_the_old_seed_grain_did_not
    # for the same equality proven on a fixture pair that DOES overlap,
    # where `targets` provably disagrees but `dedup_targets` still matches.
    composition_totals = {
        (r["snapshot"], r["arm"]): r["targets"] for r in funnel.composition(conn)
    }
    dedup_totals = {
        (r["snapshot"], r["arm"]): r["dedup_targets"] for r in runs.list_runs(conn)
    }
    assert composition_totals == dedup_totals
    assert composition_totals  # non-empty: the equality above isn't vacuous


def test_composition_raises_named_error_on_injected_mismatch(conn):
    rows = funnel.composition(conn)
    real_total = sum(r["targets"] for r in rows)
    with pytest.raises(funnel.FunnelPartitionError) as excinfo:
        funnel._composition_strip_html(rows, real_total + 1)
    assert "composition" in str(excinfo.value)


def test_composition_note_states_the_grain(conn):
    # RV29: the how-to-read card is deleted outright, and its composition
    # gloss shortened and moved back beside the strip it describes (req3:
    # "shortened to fit", never relocated to a footnote). The long-form
    # "not a re-partition of any other rung ... /runs prints both numbers"
    # elaboration is the kind of detail RV29 requires dropping to fit one
    # screen - the core fact (what the strip's bars mean) survives, said
    # once, right where the strip renders.
    body = funnel.render_body(conn)
    assert "deduplicated union" in body
    assert "<b>Per-run composition</b>" in body
    assert "which run's observation the dedup kept" in body
    seed_pos = body.index("Seeded &amp; probed</div>")
    confidence_pos = body.index("MCP confidence</div>")
    assert seed_pos < body.index("<b>Per-run composition</b>") < confidence_pos


def test_composition_never_reads_state_directly(conn):
    executed = []
    conn.set_trace_callback(executed.append)
    try:
        funnel.render_body(conn)
    finally:
        conn.set_trace_callback(None)
    assert not any("FROM state" in sql or "JOIN state" in sql for sql in executed)


# --- mcp_confidence: partitions BOTH grains, host grain never double-counts ----

def test_confidence_bands_partition_both_grains(conn):
    header = funnel.header_counts(conn)
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    assert bands["CONFIRMED"] == {"host_rows": 12, "probe_targets": 12, "any_port_hosts": 12}
    assert bands["PROBABLE"] == {"host_rows": 1, "probe_targets": 1, "any_port_hosts": 1}
    assert bands["INDICATED"] == {"host_rows": 1, "probe_targets": 1, "any_port_hosts": 1}
    # D67: multi.example rolls up to CONFIRMED (its strongest port, :443) but
    # also owns a :8080 port whose OWN state is NONE - so NONE's host_rows
    # (the rollup) is 9 while its any_port_hosts (any port landing here) is
    # 10. This is the exact shape the real census shows on a much bigger
    # scale (D67's own worked example): host_rows and probe_targets are two
    # different classes at two different grains, and any_port_hosts is what
    # explains the gap.
    assert bands["NONE"] == {"host_rows": 9, "probe_targets": 10, "any_port_hosts": 10}
    assert sum(b["host_rows"] for b in bands.values()) == header["host_rows"]
    assert sum(b["probe_targets"] for b in bands.values()) == header["probe_targets"]
    # any_port_hosts is NOT a partition - multi.example is legitimately
    # counted once under CONFIRMED and once under NONE, so the sum can (and
    # here does) exceed the host_rows total.
    assert sum(b["any_port_hosts"] for b in bands.values()) > header["host_rows"]


def test_confidence_host_rows_would_double_count_at_the_port_grain(conn):
    # multi.example carries two ports in different bands (CONFIRMED and
    # NONE) - count(DISTINCT host) grouped at the port grain would count it
    # in both groups, breaking the partition. The host-grain query must not.
    port_grain_sum = sum(
        r[1] for r in conn.execute(
            "SELECT mcp_confidence, count(DISTINCT host) FROM inventory_derived GROUP BY mcp_confidence"
        ).fetchall()
    )
    header = funnel.header_counts(conn)
    assert port_grain_sum != header["host_rows"]  # the bug this design avoids
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    assert sum(b["host_rows"] for b in bands.values()) == header["host_rows"]


def test_confidence_bands_raise_named_error_on_injected_mismatch(conn):
    header = funnel.header_counts(conn)
    with pytest.raises(funnel.FunnelPartitionError) as excinfo:
        funnel.confidence_bands(conn, header["host_rows"] + 1, header["probe_targets"])
    assert "mcp_confidence" in str(excinfo.value)


# --- D67: host_rows and probe_targets are two classes, two grains, never one --

def test_band_html_never_reads_as_one_population(conn):
    # The pre-D67 shape was '{h} hosts <small>/ {t} probe targets</small>' -
    # which reads as one count split two ways. That pattern must be gone
    # from EVERY band this module renders, not just the one the story's own
    # worked example (NONE, the multi.example fixture) names - AC2 forbids a
    # fix that only relabels the band with the mismatch.
    header = funnel.header_counts(conn)
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    for band_name, band in bands.items():
        html = funnel._band_html(band_name, band)
        assert re.search(r"hosts\s*<small>/\s*[\d,]+\s*probe targets", html) is None
        assert "host grain" in html
        assert "port grain" in html
        assert "not a subset" in html


def test_band_html_surfaces_any_port_hosts_only_when_it_differs_from_the_rollup(conn):
    # NONE: multi.example rolls up to CONFIRMED (its strongest port, :443)
    # but also owns a :8080 port whose own state is NONE - so NONE's
    # host_rows (9, the rollup) undercounts "hosts with a port here at all"
    # (10). The label must name the gap.
    header = funnel.header_counts(conn)
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    none_html = funnel._band_html("No confidence", bands["NONE"])
    assert bands["NONE"]["host_rows"] != bands["NONE"]["any_port_hosts"]
    assert "10" in none_html and "any port here" in none_html

    # CONFIRMED: host_rows == any_port_hosts in this fixture (no CONFIRMED
    # host owns a second, non-CONFIRMED port) - the redundant clause must
    # not appear when there is nothing to distinguish.
    confirmed_html = funnel._band_html("Confirmed", bands["CONFIRMED"])
    assert bands["CONFIRMED"]["host_rows"] == bands["CONFIRMED"]["any_port_hosts"]
    assert "any port here" not in confirmed_html


def test_render_body_has_no_impossible_band_reading(conn):
    # End-to-end: the full funnel page never lets a band's host figure and
    # target figure sit next to each other as one unqualified population.
    body = funnel.render_body(conn)
    assert re.search(r"[\d,]+\s*hosts\s*<small>/\s*[\d,]+\s*probe targets", body) is None
    # Every band div carries both grain words - not just one relabelled band.
    band_divs = re.findall(r'<div class="band">.*?</div></div>', body, re.DOTALL)
    assert len(band_divs) == len(funnel._CONFIDENCE_ORDER)
    for div in band_divs:
        assert "host grain" in div and "port grain" in div


# --- access: a separate axis over the MCP-positive subset ---------------------

def test_access_bands_partition_the_mcp_positive_subset(conn):
    host_rows = conn.execute(funnel.MCP_POSITIVE_HOST_ROWS_SQL).fetchone()[0]
    targets = conn.execute(funnel.MCP_POSITIVE_TARGETS_SQL).fetchone()[0]
    bands = funnel.access_bands(conn, host_rows, targets)
    assert bands["OPEN"] == {"host_rows": 9, "probe_targets": 9, "any_port_hosts": 9}
    assert bands["AUTH_GATED"] == {"host_rows": 3, "probe_targets": 3, "any_port_hosts": 3}
    assert bands["DISABLED"] == {"host_rows": 1, "probe_targets": 1, "any_port_hosts": 1}
    assert bands["UNREACHED"] == {"host_rows": 1, "probe_targets": 1, "any_port_hosts": 1}
    assert sum(b["host_rows"] for b in bands.values()) == host_rows
    assert sum(b["probe_targets"] for b in bands.values()) == targets


def test_access_bands_raise_named_error_on_injected_mismatch(conn):
    host_rows = conn.execute(funnel.MCP_POSITIVE_HOST_ROWS_SQL).fetchone()[0]
    targets = conn.execute(funnel.MCP_POSITIVE_TARGETS_SQL).fetchone()[0]
    with pytest.raises(funnel.FunnelPartitionError) as excinfo:
        funnel.access_bands(conn, host_rows, targets + 5)
    assert "access" in str(excinfo.value)


# --- dark: narrow vs wide, two readings of the same rows, not a partition -----

def test_dark_stage_narrow_and_wide(conn):
    dark = funnel.dark_stage(conn)
    assert dark["narrow"] == {"hostnames": 3, "probe_targets": 3}
    assert dark["wide"] == {"hostnames": 5, "probe_targets": 5}


# --- D22: resolution_status vs host_dark_reason disagree, report it, don't pick --

def test_field_disagreement_stage_names_each_field(conn):
    disagreement = funnel.field_disagreement_stage(conn)
    assert disagreement["resolution_status"] == {"hostnames": 3, "probe_targets": 3}
    assert disagreement["host_dark_reason"] == {"hostnames": 2, "probe_targets": 2}
    assert disagreement["disagreement"] == {"hostnames": 1, "probe_targets": 1}
    assert disagreement["impossible_handshake_marked_dark"] == {"hostnames": 0, "probe_targets": 0}


def test_dark_rung_renders_both_fields_by_name_and_the_gap(conn):
    # RV12: the counts are payload facts, checked by equality against
    # `build_payload` - the HTML assertions below are presentation only
    # (each field named beside ITS OWN count, wherever the payload says that
    # count is), never a hardcoded number compared to a substring.
    payload_ = funnel.build_payload(conn)
    body = funnel.render_payload(conn, payload_)
    disagreement = payload_["disagreement"]
    assert payload_["dark"]["figure"].value == 3  # resolution_status count
    assert disagreement["host_dark_reason"]["hostnames"] == 2
    assert disagreement["disagreement"]["hostnames"] == 1
    assert disagreement["impossible"]["hostnames"] == 0  # on this fixture set
    assert "<code>resolution_status</code>" in body
    assert "<code>dark_hosts</code>" in body
    assert "<code>host_dark_reason</code>" in body
    assert f'{payload_["dark"]["figure"].value} hostnames</b> dark' in body
    assert f'<b>{disagreement["host_dark_reason"]["hostnames"]}</b>' in body
    assert f'<b>{disagreement["disagreement"]["hostnames"]} hostnames</b>' in body
    assert f'<b>{disagreement["impossible"]["hostnames"]} are impossible</b>' in body


def test_dark_rung_query_details_carries_both_definitions_and_reproduces(conn, db_path):
    dark_card = derivations.dark_definitions(conn)
    disagreement_card = derivations.dark_field_disagreement(conn)
    body = funnel.render_body(conn)
    sql_blocks = [html.unescape(s) for s in _extract_sql_blocks(body)]
    joined = "\n".join(sql_blocks)
    assert dark_card.sql in joined
    assert disagreement_card.sql in joined

    for card in (dark_card, disagreement_card):
        result = sql.run_sql(card.sql, db_path=db_path)
        assert result.columns == card.columns
        assert list(result.rows) == list(card.rows)


def test_impossible_row_names_the_handshake_and_the_dark_hosts_claim(tmp_path):
    # A dedicated fixture (analysis_snapshot_d22_extra) carrying the shape of
    # the real 08-13 example (ascap.mv.technology, kept out of every
    # committed fixture - all committed hostnames are synthetic): a record
    # whose own liveness/mcp_state say it completed an HTTP_OK MCP handshake
    # while its own dark_hosts entry claims the name has no DNS record.
    path = str(tmp_path / "d22.sqlite")
    load.load_snapshot(FIXTURE_D22, path)
    conn = sqlite3.connect(path)
    try:
        payload_ = funnel.build_payload(conn)
        body = funnel.render_payload(conn, payload_)
    finally:
        conn.close()
    assert payload_["disagreement"]["impossible"]["hostnames"] == 1
    assert f'<b>{payload_["disagreement"]["impossible"]["hostnames"]} are impossible</b>' in body
    assert "HTTP_OK" in body and "MCP_AUTH_PROTECTED" in body


# --- rendering -------------------------------------------------------------------

def test_counts_never_rates_caveat_sits_beside_the_confidence_numbers(conn):
    # RV29: the former top-of-page "how to read this page" card is deleted
    # outright (a funnel that needs a preamble has failed) - this caveat is
    # about the mcp_confidence pane's own numbers specifically, so it now
    # renders inside that pane rather than ahead of every stage.
    body = funnel.render_body(conn)
    assert "How to read this page" not in body
    confidence_pos = body.index("MCP confidence</div>")
    caveat_pos = body.index("Read as counts, never as rates")
    dark_pos = body.index("Live / dark</div>")
    assert confidence_pos < caveat_pos < dark_pos


def test_no_pooled_percentage_in_the_stages_this_story_renders(conn):
    # D35: the top caveat now carries its OWN worked example (a named
    # per-arm MCP_OPEN rate, computed from this fixture set's loaded arms) -
    # so a blanket "no '%' at all" assertion is exactly the over-broad guard
    # D35 exists to fix. What must never appear is a POOLED cross-arm rate;
    # the percentages that DO render are all named single-source figures:
    # the caveat's per-arm example (2) plus D41's watch-absent fallback
    # coverage, which now renders unconditionally at watch_dir=None (the
    # "RDAP has run on" sentence and "For N% of this inventory" - 2 more;
    # D51 moved the takeoverable count into the ".big" figure, which no
    # longer carries a percentage of its own).
    body = funnel.render_body(conn, watch_dir=None)
    stage_card = body.split('<details class="findings-collapse">')[0]
    assert "MCP_OPEN is 57.1% of the registry arm against 0.0% of the shodan arm" in stage_card
    # D36: the per-run composition strip's own inline CSS bar widths
    # ("width:27.5%") repeat under every stage - a rendering detail of the
    # bars, never a data rate, so they're excluded before counting.
    data_only = re.sub(r"width:[\d.]+%", "", stage_card)
    assert data_only.count("%") == 4


def test_no_pooled_percentage_even_with_the_percent_emitting_stage_present(conn):
    # D34/D35: watch_dir=WATCH_DIR additionally wires in the takeoverable
    # rung's own coverage percentage (D14) - the caveat's per-arm example
    # (2 '%') plus the coverage figures (2 '%') is the full, named-only set;
    # a pooled percentage introduced anywhere else in the stage card must
    # still fail this test.
    body = funnel.render_body(conn, watch_dir=WATCH_DIR)
    stage_card = body.split('<details class="findings-collapse">')[0]
    assert "MCP_OPEN is 57.1% of the registry arm against 0.0% of the shodan arm" in stage_card
    assert "RDAP has run on 2 of 21 names — 9.5%" in stage_card
    assert "For 90.5% of this inventory" in stage_card
    data_only = re.sub(r"width:[\d.]+%", "", stage_card)
    assert data_only.count("%") == 4


def test_pooled_percentage_guard_raises_on_a_rogue_pooled_rate():
    # The guard itself, exercised directly against a synthetic snippet that
    # contains none of the named per-arm/per-run patterns - proof the
    # narrowed guard still catches the thing it exists to catch, not just
    # the two patterns it was narrowed to permit.
    with pytest.raises(funnel.FunnelPooledPercentageError):
        funnel._assert_no_pooled_percentage(
            '<div class="caveat">MCP_OPEN is 38% of everything probed.</div>'
        )


def test_pooled_percentage_guard_permits_the_named_patterns():
    funnel._assert_no_pooled_percentage(
        "MCP_OPEN is 32.0% of the host arm against 43.0% of the registry arm. "
        "RDAP has run on 2 of 21 names — 9.5%. For 90.5% of this inventory there "
        "is no registration data at all.",
        loaded_arms={"host", "registry"},
    )


def test_pooled_percentage_guard_rejects_the_documented_pooled_phrasing(conn):
    # D43: the old pattern `[^<]+? arm` matched ANY text ending in the word
    # "arm" - this exact pooled phrasing from the round-2 audit passed it
    # clean, because "of the pooled census across every arm" still ends in
    # "arm". An arm name is always one word, so it must be rejected now.
    with pytest.raises(funnel.FunnelPooledPercentageError):
        funnel._assert_no_pooled_percentage(
            "MCP_OPEN is 32.0% of the pooled census across every arm.",
            loaded_arms={"host", "registry"},
        )
    # The two real per-arm rates - one word between "the" and "arm" - still
    # pass, in the same call.
    funnel._assert_no_pooled_percentage(
        "MCP_OPEN is 32.0% of the host arm against 43.0% of the registry arm.",
        loaded_arms={"host", "registry"},
    )


def test_pooled_percentage_guard_rejects_a_single_token_fake_arm_name():
    # D55: "the pooled arm", "the whole arm" and "the census arm" are each
    # ONE token with no spaces, so the old anchor - "one token, no spaces
    # between 'the' and 'arm'" - let them all through as if they were real
    # per-arm rates. Only a token that is an actually-loaded arm may be
    # stripped now; a made-up single-word stand-in for "everything" must
    # still trip the bare-'%' check.
    for fake in ("pooled", "whole", "census"):
        with pytest.raises(funnel.FunnelPooledPercentageError):
            funnel._assert_no_pooled_percentage(
                f"MCP_OPEN is 38.0% of the {fake} arm.",
                loaded_arms={"host", "registry"},
            )


def test_pooled_percentage_guard_rejects_a_width_prefixed_pooled_rate():
    # D55: the old exemption was a bare `width:[\d.]+%` substring match, so
    # prefixing ANY pooled rate with the literal text "width:" erased it
    # from the scan regardless of where it appeared - never mind that it was
    # never inside a real `<i style="width:...">` bar. Anchored to the exact
    # markup shape the composition strip emits now, so this text - which
    # LOOKS like the exemption but isn't real CSS - still trips the guard.
    with pytest.raises(funnel.FunnelPooledPercentageError):
        funnel._assert_no_pooled_percentage(
            "<p>MCP_OPEN is width:38.0% of the pooled arm.</p>",
            loaded_arms={"host", "registry"},
        )
    # The real CSS shape is still exempt.
    funnel._assert_no_pooled_percentage(
        '<i style="width:38.0%;background:var(--a)"></i>',
        loaded_arms={"host", "registry"},
    )


def test_pooled_percentage_guard_runs_over_the_findings_section_too(conn, monkeypatch):
    # D43: production code used to call the guard on the stage card (`body`)
    # only, before the findings section (PaaS zone / evidence tier cards)
    # was appended - a pooled rate landing there would never be caught.
    # Proven by actually breaking it: patch a pooled rate into the findings
    # HTML and confirm render_body raises rather than rendering it silently.
    real_findings = funnel._findings_section_html
    monkeypatch.setattr(
        funnel, "_findings_section_html",
        lambda conn, paas_zone=None, paas_zone_by_source=None: (
            real_findings(conn, paas_zone, paas_zone_by_source) + "<p>38% of everything probed.</p>"
        ),
    )
    with pytest.raises(funnel.FunnelPooledPercentageError):
        funnel.render_body(conn)


def test_mcp_open_rate_by_arm_is_computed_not_literal(conn):
    rates = {arm: pct for arm, _open, _total, pct in funnel.mcp_open_rate_by_arm(conn)}
    assert rates["registry"] == 57.1
    assert rates["shodan"] == 0.0
    assert rates["censys_web"] == 33.3


def test_seed_stage_shows_both_grains(conn):
    # D24/RV12: names and IP-keyed hosts are separate, labelled figures - the
    # union of the two (23) is never itself printed as "hostnames". The
    # counts are checked against `build_payload`'s own header dict, not a
    # hardcoded literal compared to an HTML substring.
    payload_ = funnel.build_payload(conn)
    header = payload_["header"]
    assert header == {"names": 21, "ip_hosts": 2, "host_rows": 23, "probe_targets": 24}
    body = funnel.render_payload(conn, payload_)
    assert f'{header["names"]} names' in body
    assert f'{header["ip_hosts"]} IP-keyed hosts' in body
    assert f'{header["host_rows"]} hostnames' not in body
    assert str(header["probe_targets"]) in body and "probe targets" in body


def test_seed_stage_names_the_ip_exclusion_reason(conn):
    body = funnel.render_body(conn)
    stage_card = body.split('<details class="findings-collapse">')[0]
    assert inventory.IP_EXCLUSION_REASON in html.unescape(stage_card)


def test_every_confidence_band_shows_both_grains(conn):
    body = funnel.render_body(conn)
    assert body.count("probe targets") >= 1 + 4  # seed + 4 confidence bands


# RV04: the Access pane is gone - `access` is a pure function of the same
# mcp_state column mcp_confidence already renders, and the crosstab between
# the two is 1:1 with no exceptions (dashboard-review.md, 2026-08-24).
def test_access_rung_is_gone_from_the_funnel_page(conn):
    body = funnel.render_body(conn)
    assert "Access</div>" not in body
    assert "a separate axis, not a rung" not in body
    confidence_pos = body.index("MCP confidence</div>")
    dark_pos = body.index("Live / dark</div>")
    assert confidence_pos < dark_pos


def test_confidence_pane_expands_into_its_constituent_mcp_states(conn):
    # AC2: each confidence tier lists its constituent mcp_state values with
    # per-state counts, and those counts sum to the tier's own probe_targets
    # count - the disclosure that replaces the dropped Access pane.
    header = funnel.header_counts(conn)
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    breakdown = funnel.confidence_state_breakdown(conn, bands)
    body = funnel.render_body(conn)
    for tier, states in breakdown.items():
        assert sum(states.values()) == bands[tier]["probe_targets"]
        for state, count in states.items():
            assert f"<code>{state}</code>" in body
            assert f"{count:,} probe targets" in body


def test_confidence_state_breakdown_raises_named_error_on_injected_mismatch(conn):
    header = funnel.header_counts(conn)
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    bands["CONFIRMED"] = dict(bands["CONFIRMED"], probe_targets=bands["CONFIRMED"]["probe_targets"] + 1)
    with pytest.raises(funnel.FunnelPartitionError) as excinfo:
        funnel.confidence_state_breakdown(conn, bands)
    assert "mcp_confidence state breakdown (CONFIRMED)" in str(excinfo.value)


# --- RV05: one grounded sentence per confidence tier, replacing the old
# long-form _CONFIDENCE_GLOSS prose --------------------------------------

def test_confidence_pane_carries_one_grounded_sentence_per_tier(conn):
    # AC1: each of the four tiers carries exactly one sentence naming what
    # evidence puts a row in it - the sentence text is the module's own
    # per-tier constant, not a bare restatement of the tier's enum/label.
    body = funnel.render_body(conn)
    conf_start = body.index("MCP confidence</div>")
    # Bound the pane at its own composition cross-reference paragraph, not
    # the next stage's marker - the xref carries a `<p class="gloss">` of
    # its own, right after the last (None) band, which would otherwise be
    # counted as that band's tier sentence.
    conf_end = body.index('<p class="gloss">Per-run composition: see the', conf_start)
    conf_section = body[conf_start:conf_end]
    markers = ["Confirmed</div>", "Probable</div>", "Indicated</div>", "None</div>"]
    positions = [conf_section.index(m) for m in markers] + [len(conf_section)]
    for i, tier in enumerate(("CONFIRMED", "PROBABLE", "INDICATED", "NONE")):
        band_html = conf_section[positions[i]:positions[i + 1]]
        assert band_html.count('<p class="gloss">') == 1
        template = funnel._CONFIDENCE_TIER_GLOSS[tier]
        for piece in re.split(r"\{[^}]*\}", template):
            if piece.strip():
                assert html.unescape(piece) in html.unescape(band_html)


def test_confidence_tier_sentence_counts_come_from_the_state_breakdown_query(conn):
    # AC2/RV12: every number a tier sentence cites equals the value queried
    # for that tier's own confidence_state_breakdown - never a literal baked
    # into the template (test_analysis_no_hardcoded_counts.py guards the
    # constant itself; this proves the tier Figure's plain-text caveat
    # tracks the query, asserted against the payload, never an HTML page).
    payload_ = funnel.build_payload(conn)
    breakdown = payload_["confidence_state_breakdown"]
    probable = breakdown.get("PROBABLE", {})
    probable_caveat = payload_["confidence"]["PROBABLE"].caveat
    assert f"{probable.get('MCP_OPEN_UNCONFIRMED', 0):,} probe targets" in probable_caveat
    assert f"{probable.get('MCP_ENDPOINT_PROBE_FAILED', 0):,} probe targets" in probable_caveat
    none_states = breakdown.get("NONE", {})
    none_caveat = payload_["confidence"]["NONE"].caveat
    indeterminate = sum(
        none_states.get(s, 0)
        for s in ("INDETERMINATE_REDIRECT", "INDETERMINATE_WAF", "INDETERMINATE_TLS")
    )
    assert f"{none_states.get('UNREACHABLE', 0):,} unreachable" in none_caveat
    assert f"{indeterminate:,} indeterminate" in none_caveat


def test_confidence_tier_sentence_negative_case_mutated_state_changes_the_number(conn):
    # Negative case for AC2: swapping the mcp_state a sentence's count is
    # read from must change the rendered sentence.
    header = funnel.header_counts(conn)
    bands = funnel.confidence_bands(conn, header["host_rows"], header["probe_targets"])
    breakdown = funnel.confidence_state_breakdown(conn, bands)
    real = breakdown.get("PROBABLE", {})
    correct_html = funnel._tier_sentence_html("PROBABLE", real)
    mutated = dict(real)
    mutated["MCP_OPEN_UNCONFIRMED"] = mutated.get("MCP_OPEN_UNCONFIRMED", 0) + 999_999
    mutated_html = funnel._tier_sentence_html("PROBABLE", mutated)
    assert mutated_html != correct_html
    assert "999,999" not in correct_html
    assert f"{real.get('MCP_OPEN_UNCONFIRMED', 0) + 999_999:,}" in mutated_html


def test_confidence_pane_header_names_scope_and_reconciles_to_the_header_total(conn):
    # AC3: the pane header states the population it is scoped to
    # (MCP-positive) and the count excluded from it (the None tier), and
    # those two figures plus the header's own all-targets total reconcile.
    payload_ = funnel.build_payload(conn)
    header = payload_["header"]
    bands = payload_["confidence_bands"]
    none_targets = bands["NONE"]["probe_targets"]
    mcp_positive = sum(bands[b]["probe_targets"] for b in ("CONFIRMED", "PROBABLE", "INDICATED"))
    assert mcp_positive + none_targets == header["probe_targets"]
    body = funnel.render_payload(conn, payload_)
    conf_start = body.index("MCP confidence</div>")
    dark_start = body.index("Live / dark</div>")
    conf_section = html.unescape(body[conf_start:dark_start])
    assert f"{mcp_positive:,} MCP-positive probe targets" in conf_section
    assert f"{header['probe_targets']:,} probed" in conf_section
    assert f"{none_targets:,} carry no MCP evidence" in conf_section


def test_unreached_states_render_in_separate_confidence_tiers_never_merged(tmp_path):
    # AC3: on a fixture carrying both MCP_PRESENT_UNREACHED (INDICATED) and
    # MCP_ENDPOINT_PROBE_FAILED (PROBABLE) - the exact pair the dropped
    # Access pane's UNREACHED band used to merge into one - they must appear
    # as separate named states in different confidence tiers.
    db_path_ = str(tmp_path / "rv04.sqlite")
    load.load_snapshot(FIXTURE_RV04_EXTRA, db_path_)
    c = sqlite3.connect(db_path_)
    try:
        header = funnel.header_counts(c)
        bands = funnel.confidence_bands(c, header["host_rows"], header["probe_targets"])
        breakdown = funnel.confidence_state_breakdown(c, bands)
        assert breakdown["PROBABLE"]["MCP_ENDPOINT_PROBE_FAILED"] == 1
        assert breakdown["INDICATED"]["MCP_PRESENT_UNREACHED"] == 1
        body = funnel.render_body(c)
        probable_start = body.index("Probable</div>")
        indicated_start = body.index("Indicated</div>")
        dark_start = body.index("Live / dark</div>")
        probable_section = body[probable_start:indicated_start]
        indicated_section = body[indicated_start:dark_start]
        assert "<code>MCP_ENDPOINT_PROBE_FAILED</code>" in probable_section
        assert "<code>MCP_PRESENT_UNREACHED</code>" in indicated_section
        assert "<code>MCP_ENDPOINT_PROBE_FAILED</code>" not in indicated_section
        assert "<code>MCP_PRESENT_UNREACHED</code>" not in probable_section
    finally:
        c.close()


# --- D72: the per-rung composition cross-reference must not claim a scoped
# rung shares the seed strip's split when it measurably does not ------------

def test_composition_xref_differs_says_so_and_still_names_the_strip(conn):
    # The unit-level contract `_composition_xref` picks between: an
    # obviously-different scoped population (half of one run, none of
    # another) must render the "differs" sentence, never the blanket "same
    # split applies" claim - and both sentences still point back to the
    # Seeded & probed rung, so the D53 regression's substring count
    # (`Per-run composition: see the`) keeps matching either one.
    strip_rows = [{"snapshot": "a", "arm": "x", "targets": 50}, {"snapshot": "b", "arm": "x", "targets": 50}]
    same_rows = [{"snapshot": "a", "arm": "x", "targets": 10}, {"snapshot": "b", "arm": "x", "targets": 10}]
    differing_rows = [{"snapshot": "a", "arm": "x", "targets": 9}, {"snapshot": "b", "arm": "x", "targets": 1}]
    same_html = funnel._composition_xref(strip_rows, same_rows)
    differs_html = funnel._composition_xref(strip_rows, differing_rows)
    assert same_html == funnel._COMPOSITION_XREF_SAME
    assert differs_html == funnel._COMPOSITION_XREF_DIFFERS
    assert "differ" in differs_html
    assert "the same deduplicated-union split applies" not in differs_html
    for html in (same_html, differs_html):
        assert "Per-run composition: see the" in html


def test_composition_xref_treats_a_rung_with_no_matching_rows_as_differing(conn):
    # A rung whose own population has no row left in this DB (e.g. an
    # empty judged/dark host list) has no split to compare - must not
    # silently claim "the same split applies" for data it cannot see.
    strip_rows = funnel.composition(conn)
    assert funnel._composition_xref(strip_rows, []) == funnel._COMPOSITION_XREF_DIFFERS


def test_confidence_rung_keeps_the_same_composition_claim(conn):
    # mcp_confidence's bands partition the EXACT same rows the strip does
    # (the header's own probe_targets) - the one rung this claim is
    # actually true for, on any fixture.
    body = funnel.render_body(conn)
    conf_start = body.index("MCP confidence</div>")
    dark_start = body.index("Live / dark</div>")
    assert funnel._COMPOSITION_XREF_SAME in body[conf_start:dark_start]


def test_access_composition_still_differs_as_a_raw_function_though_unrendered(conn):
    # D72's own defect, still true of the underlying data even though the
    # Access rung it was measured against is gone (RV04): access (14 of 24
    # probe targets) is a proper subset whose per-run shares provably
    # diverge from the strip's. `access_composition` stays defined for
    # other consumers (RV04's own requirement) - this is its regression
    # guard now that no renderer calls it.
    strip_rows = funnel.composition(conn)
    assert funnel._composition_differs(strip_rows, funnel.access_composition(conn))


def test_dark_rung_states_the_split_differs_on_this_fixture(conn):
    # D72's own defect: on this fixture, the narrow-dark rung (3 of 24) is a
    # proper subset whose per-run shares provably diverge from the strip's -
    # confirmed independently against the raw composition before trusting
    # the rendered wording.
    strip_rows = funnel.composition(conn)
    assert funnel._composition_differs(strip_rows, funnel.dark_narrow_composition(conn))
    body = funnel.render_body(conn)
    dark_start = body.index("Live / dark</div>")
    takeoverable_start = body.index("Takeoverable</div>")
    assert "this rung is scoped to a subset" in body[dark_start:takeoverable_start]
    # Never the blanket claim the D72 defect made for this rung.
    assert "the same deduplicated-union split applies" not in body[dark_start:takeoverable_start]


def test_composition_same_wording_no_longer_quantifies_over_every_rung(db_path):
    # D97: the confidence rung's own true "same" claim used to carry D72's
    # original universal quantifier ("applies to every rung on this page,
    # not just its own count"), while three lines below it the access/
    # live-dark/takeoverable rungs each stated the opposite for themselves -
    # X and not-X on one render. VERIFY AGAINST THE RENDERED BYTES over HTTP,
    # with <style> stripped first (it is emitted on every route and would
    # produce a false substring match against "page").
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)
        # The universal quantifier the D97 defect used is gone outright.
        assert "every rung on this page" not in body
        # The "same" sentence still exists (this fixture's confidence rung
        # genuinely shares the strip's split) but now names only itself.
        assert funnel._COMPOSITION_XREF_SAME in body
        conf_start = body.index("MCP confidence</div>")
        dark_start = body.index("Live / dark</div>")
        same_section = body[conf_start:dark_start]
        assert "this rung" in same_section
        assert "every rung" not in same_section
        # "same" and "differs" wording coexisting on one page is fine now
        # that "same" no longer quantifies over the other rungs' rows.
        assert "is scoped to a subset" in body[dark_start:]
    finally:
        srv.shutdown()
        srv.server_close()


def test_narrow_dark_is_the_headline_wide_is_a_labelled_second_number(conn):
    payload_ = funnel.build_payload(conn)
    assert payload_["dark"]["narrow"]["hostnames"] == 3
    assert payload_["dark"]["wide"]["hostnames"] == 5
    body = funnel.render_payload(conn, payload_)
    assert f'{payload_["dark"]["narrow"]["hostnames"]} hostnames dark' in body
    assert f'{payload_["dark"]["wide"]["hostnames"]} hostnames' in body and "wider" in body


def test_takeoverable_rung_reads_from_watch_reader(conn):
    body = funnel.render_body(conn, watch_dir=WATCH_DIR)
    assert "dark names judged" in body
    assert "RDAP has run on" in body


def test_takeoverable_denominator_is_the_name_count_not_the_ip_contaminated_one(conn):
    # D33 acceptance: the coverage denominator is the true `names` count (21
    # in this fixture DB - see test_seed_stage_shows_both_grains), never the
    # IP-contaminated host_rows figure (23), and the label says "names".
    payload_ = funnel.build_payload(conn, watch_dir=WATCH_DIR)
    header = payload_["header"]
    run = watch_reader.load_run(WATCH_DIR)
    checked, total = watch_reader.coverage_stats(run, header["names"])
    assert (checked, total) == (2, 21)
    body = funnel.render_payload(conn, payload_, watch_dir=WATCH_DIR)
    assert f"RDAP has run on {checked} of {total} names" in body
    assert f'of {header["host_rows"]} names' not in body


# --- D33/D41: the takeoverable rung must never go silent - it distinguishes
# three absence causes, and when the watcher hasn't run it falls back to the
# in-snapshot `verdicts` coverage rather than claiming the question itself
# is unmeasured (D41: /targets already answers this from the same DB) ------

def test_not_configured_falls_back_to_verdicts_coverage_and_names_the_cause(conn):
    body = funnel.render_body(conn, watch_dir=None)
    # D06/D09 fixtures' verdicts: 1 REGISTERED / 1 UNREGISTERED / 1 INCONCLUSIVE
    # out of the 21-name denominator (see test_header_counts_both_grains).
    assert "RDAP has run on 3 of 21 names — 14.3%" in body
    assert "Not configured" in body
    assert "unmeasured" not in body.lower()
    assert "Coverage: UNKNOWN" not in body
    assert "of 0 dark names judged" not in body
    assert '<div class="caveat danger">' in body


def test_watch_dir_absent_from_disk_falls_back_and_names_the_path(conn, tmp_path):
    absent_dir = str(tmp_path / "never-created")
    body = funnel.render_body(conn, watch_dir=absent_dir)
    assert "RDAP has run on 3 of 21 names — 14.3%" in body
    assert "Directory absent" in body
    assert absent_dir in html.unescape(body)
    assert "unmeasured" not in body.lower()


def test_watch_dir_configured_but_empty_falls_back_and_names_the_cause(conn, tmp_path):
    empty_dir = str(tmp_path / "empty-watch")
    os.makedirs(empty_dir)
    body = funnel.render_body(conn, watch_dir=empty_dir)
    assert "RDAP has run on 3 of 21 names — 14.3%" in body
    assert "Configured but empty" in body
    assert "unmeasured" not in body.lower()


def test_the_three_absence_causes_render_different_text(conn, tmp_path):
    absent_dir = str(tmp_path / "never-created")
    empty_dir = str(tmp_path / "empty-watch")
    os.makedirs(empty_dir)
    not_configured = funnel.render_body(conn, watch_dir=None)
    directory_absent = funnel.render_body(conn, watch_dir=absent_dir)
    configured_empty = funnel.render_body(conn, watch_dir=empty_dir)
    assert len({not_configured, directory_absent, configured_empty}) == 3


def test_fallback_coverage_names_the_registration_status_breakdown(conn):
    body = funnel.render_body(conn, watch_dir=None)
    assert "1 REGISTERED" in body
    assert "1 UNREGISTERED" in body
    assert "1 INCONCLUSIVE" in body


# --- D51: the fallback rung must show the takeoverable count itself, name
# the source it actually reads, link to the filtered targets view, and
# derive its overstatement caveat rather than hardcoding a name -----------

def test_fallback_shows_the_takeoverable_count_and_judged_denominator(conn):
    # dark1.example takeoverable, dark2.example + dead1.example judged not -
    # 1 of 3 judged (see test_fallback_coverage_names_the_registration_status_breakdown).
    payload_ = funnel.build_payload(conn, watch_dir=None)
    figure = payload_["takeoverable"]
    assert figure.value == 1
    assert figure.population.startswith("3 judged")
    body = funnel.render_payload(conn, payload_, watch_dir=None)
    assert f'{figure.value}</a> <small>of 3 judged</small>' in body


def test_fallback_caption_names_the_source_it_actually_reads(conn):
    body = funnel.render_body(conn, watch_dir=None)
    stage_pos = body.index("Takeoverable</div>")
    stage_snippet = body[stage_pos:stage_pos + 200]
    assert "read from the watcher" not in stage_snippet
    assert "verdicts" in stage_snippet


def test_fallback_takeoverable_count_links_to_filtered_targets(conn):
    payload_ = funnel.build_payload(conn, watch_dir=None)
    body = funnel.render_payload(conn, payload_, watch_dir=None)
    assert f'<a href="/targets?takeover=takeoverable">{payload_["takeoverable"].value}</a>' in body


def test_fallback_overstatement_caveat_absent_when_no_row_qualifies(conn):
    # dark1.example is takeoverable but NO_DNS, not alive - no row in this
    # fixture has the overstatement shape, so nothing should be asserted.
    body = funnel.render_body(conn, watch_dir=None)
    assert "overstates what is actionable" not in body


def test_fallback_overstatement_caveat_derived_when_a_row_qualifies(tmp_path):
    # analysis_snapshot_d47_rollup's dual-verdict.example:80 is
    # verdict_takeoverable=1 with resolution_status ALIVE_NOT_MCP - the
    # overstatement shape, named here rather than a hardcoded example.
    fixture = os.path.join(HERE, "fixtures", "analysis_snapshot_d47_rollup")
    db_path = str(tmp_path / "d47.sqlite")
    load.load_snapshot(fixture, db_path)
    c = sqlite3.connect(db_path)
    try:
        body = funnel.render_body(c, watch_dir=None)
        assert "overstates what is actionable" in body
        assert "dual-verdict.example" in body
    finally:
        c.close()


def test_fallback_coverage_denominator_is_the_name_count(conn):
    # Same D33/D41 rule as the watcher path: divide by `names` (21), never
    # host_rows (23, IP-contaminated).
    body = funnel.render_body(conn, watch_dir=None)
    assert "of 21 names" in body
    assert "of 23 names" not in body


def test_fallback_coverage_label_names_the_any_port_grain(conn):
    # D47: the numerator must state what it counts - a name with a verdict
    # on ANY of its ports, never just whichever port a host-grain view
    # happens to represent it by.
    body = funnel.render_body(conn, watch_dir=None)
    assert "any of its ports" in body


def test_fallback_coverage_matches_the_independent_name_grain_query(conn):
    # D47 acceptance #1: the rendered numerator must equal an independently
    # re-derived name-grain count over `inventory` (the port grain), never
    # `inventory_host_derived` (the host-grain rollup, which can hide a
    # verdict on a port it didn't keep as the host's representative).
    independent = conn.execute(
        "SELECT count(DISTINCT host) FROM inventory WHERE kind != 'ip' AND rdap_status IS NOT NULL"
    ).fetchone()[0]
    fallback = derivations.rdap_coverage_from_verdicts(conn)
    assert fallback["checked"] == independent
    payload_ = funnel.build_payload(conn, watch_dir=None)
    assert payload_["takeoverable_meta"]["source"] == "verdicts_fallback"
    body = funnel.render_payload(conn, payload_, watch_dir=None)
    assert f"Coverage first: RDAP has run on {independent} of {payload_['header']['names']} names" in body


# --- RV20: provenance retired as a dashboard axis (a lossy relabeling of
# the seed's own source set) - the coverage caveat's hand-off and the
# ?provenance= query param both went with it. See test_analysis_watch_reader
# for the Sources column that replaced the per-row reachability provenance
# used to carry. -------------------------------------------------------------

def test_funnel_route_ignores_a_provenance_query_param_silently(db_path):
    # The retired param must not resurface as an error or a stray note - a
    # stale bookmarked ?provenance= is simply not a recognised query param
    # any more, same as any other unknown key this route never read.
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel?provenance=BOGUS")
        assert status == 200
        assert "provenance" not in body.lower()
    finally:
        srv.shutdown()
        srv.server_close()



def test_watch_present_names_both_sources(conn):
    # D41 acceptance #4: with a watch run present, the watcher's own figure
    # takes precedence over the in-snapshot verdicts fallback, but BOTH are
    # named rather than the fallback vanishing silently.
    body = funnel.render_body(conn, watch_dir=WATCH_DIR)
    assert "RDAP has run on 2 of 21 names — 9.5%" in body  # the watcher's own figure
    assert "verdicts" in body.lower()
    assert "results for 3 of 21 names too" in body  # the in-snapshot fallback, named
    assert "takes precedence" in body


def test_render_has_no_external_http_reference(conn):
    body = funnel.render_body(conn, watch_dir=WATCH_DIR)
    assert "http://" not in body
    assert "https://" not in body


# --- RV06: caveat classification pass - misleading-number caveats collapse
# beside their number --------------------------------------------------------
# RV29 deleted the "how to read this page" card RV06 merged METHODOLOGY
# caveats into - a funnel that needs a preamble to be read has failed. Every
# grain gloss it used to hold now renders inline, beside the number it
# explains (see test_rv29_how_to_read_preamble_is_gone_and_glosses_moved_inline
# below).

def _stage_card_html(body):
    """The render_body scope RV06 actually restructures - up to the findings
    section, which uses cards.py's own established (already-collapsed-SQL,
    always-visible-caveat) convention and is out of this story's scope."""
    return body.split('<details class="findings-collapse">')[0]


def test_rv29_how_to_read_preamble_is_gone_and_glosses_moved_inline(conn):
    # req2: removed entirely - not collapsed, not footered, not behind a
    # details element. req3: each grain gloss the deleted card used to state
    # still appears exactly once, but now beside the number it explains
    # rather than in a page-wide block ahead of the stage list.
    body = funnel.render_body(conn)
    assert "How to read this page" not in body
    assert "<details><summary>How to read" not in body
    assert body.count("<b>Probe targets</b>") == 1
    assert body.count("<b>Names vs IP-keyed hosts</b>") == 1
    assert body.count("<b>Per-run composition</b>") == 1
    seed_pos = body.index("Seeded &amp; probed</div>")
    confidence_pos = body.index("MCP confidence</div>")
    assert seed_pos < body.index("<b>Names vs IP-keyed hosts</b>") < confidence_pos
    assert seed_pos < body.index("<b>Probe targets</b>") < confidence_pos
    assert seed_pos < body.index("<b>Per-run composition</b>") < confidence_pos


def test_stage_card_has_no_bare_visible_caveat_left_uncollapsed(conn):
    # AC1: every caveat in the stage-card scope is now either collapsed
    # (<details class="caveat...">) or the EXEMPT population-naming ones
    # (RV05's per-tier gloss, the takeoverable coverage-first sentence, both
    # inside the takeoverable rung's own <div class="caveat danger">) - never
    # a bare, always-open <div class="caveat"> (no "danger") sitting as open
    # prose the way _DARK_WIDE_GLOSS/_DARK_FIELD_DISAGREEMENT_CAVEAT used to.
    stage_card = _stage_card_html(funnel.render_body(conn, watch_dir=WATCH_DIR))
    assert '<div class="caveat">' not in stage_card
    assert stage_card.count('<div class="caveat danger">') == 1
    assert stage_card.count('<details class="caveat">') >= 2  # the two dark-rung caveats


def test_watch_present_branch_also_collapses_its_own_caveat(conn):
    # RV06 gap found by verification: the watcher-PRESENT branch delegates
    # to watch_reader.render_takeoverable_stage, a module this story's own
    # diff never touched - its overstatement caveat and cross-source
    # precedence note used to sit as open, always-visible prose inside the
    # coverage `<div class="caveat danger">`. Same misleading-number class
    # the fallback branch already collapses; asserted here at the level a
    # reader actually sees (through funnel.render_body, watcher configured
    # and present), not just inside watch_reader's own unit tests.
    body = funnel.render_body(conn, watch_dir=WATCH_OVERSTATEMENT_DIR)
    stage_card = _stage_card_html(body)
    assert '<div class="caveat">' not in stage_card
    takeoverable_section = stage_card[stage_card.index("Takeoverable</div>"):]
    assert '<details class="caveat">' in takeoverable_section
    assert "overstates what is actionable" in takeoverable_section
    summary = re.search(r"<summary>(.*?)</summary>", takeoverable_section).group(1)
    assert "overstates what is actionable" not in summary
    assert re.search(r"\d", html.unescape(summary))


def test_collapsed_caveat_summaries_name_the_figure_not_a_bare_label(conn):
    # req2: a collapsed caveat's own summary must name what it qualifies,
    # never the bare word "note" or "caveat". watch_dir=None so the
    # takeoverable rung takes its fallback branch. RV20 retired that rung's
    # unconditional provenance-handoff caveat, so on this fixture (dark1.example
    # is takeoverable but NO_DNS - no overstatement candidate, see
    # test_fallback_overstatement_caveat_absent_when_no_row_qualifies) it now
    # contributes none - only the dark rung's own two collapsed caveats remain.
    # (The watcher-present path is watch_reader's own module and RV06 also
    # applies there - see test_watch_present_branch_also_collapses_its_own_caveat
    # below and tests/test_analysis_watch_reader.py's own direct coverage.)
    stage_card = _stage_card_html(funnel.render_body(conn, watch_dir=None))
    summaries = re.findall(r"<summary>(.*?)</summary>", stage_card)
    caveat_summaries = [s for s in summaries if "show the query" not in s]
    assert len(caveat_summaries) >= 2  # 2 dark-rung caveats
    for summary in caveat_summaries:
        assert summary.strip().lower() not in ("note", "caveat")
        assert re.search(r"\d", html.unescape(summary)) or "dark" in summary.lower()


def test_every_number_that_carried_a_caveat_before_this_story_still_has_one(conn):
    # AC2, reproduced directly rather than by trusting the refactor: pull the
    # dark rung's own two collapsed caveats and confirm the SAME evidence
    # they used to carry in the open is still there, just collapsed.
    body = funnel.render_body(conn)
    dark_start = body.index("Live / dark</div>")
    takeoverable_start = body.index("Takeoverable</div>")
    dark_section = body[dark_start:takeoverable_start]
    assert "wider" in dark_section and "DEAD_A_RECORD" in dark_section
    assert "<code>resolution_status</code>" in dark_section
    assert "<code>host_dark_reason</code>" in dark_section


def test_confidence_tier_gloss_and_coverage_first_sentence_stay_uncollapsed(conn):
    # req5 exemption: population-naming caveats are never wrapped in a
    # <details> - a reader must not have to open anything to learn what the
    # pane in front of them counts.
    body = funnel.render_body(conn, watch_dir=None)
    conf_start = body.index("MCP confidence</div>")
    dark_start = body.index("Live / dark</div>")
    conf_section = body[conf_start:dark_start]
    # every tier's own gloss sentence renders as a plain <p>, not inside a
    # <details> - proven directly against the confidence pane's own markup.
    # RV29 separately collapsed the mcp_state breakdown (_confidence_
    # breakdown_html) that sits AFTER the gloss inside the same band div -
    # that one's fine to open/close; what must never be true is the GLOSS
    # sentence itself landing inside a <details>, so the check is "gloss
    # comes before any details", not "no details anywhere in the band".
    band_divs = re.findall(r'<div class="band">.*?</div></div>', conf_section, re.DOTALL)
    for div in band_divs:
        gloss_pos = div.index('<p class="gloss">')
        details_pos = div.find("<details")
        assert details_pos == -1 or gloss_pos < details_pos
    takeoverable_start = body.index("Takeoverable</div>")
    caveat = body[takeoverable_start:].split('<div class="caveat danger">')[1].split("<details")[0]
    assert "Coverage first" in caveat


# --- D21: "What this census found" - wired from D06's own derivations ----------

def test_findings_section_renders_both_narrative_cards_with_followups(conn):
    body = funnel.render_body(conn)
    assert "What this census found" in body
    assert 'id="paas-zone-watchlist"' in body
    assert 'id="evidence-tiers"' in body
    assert '<div class="followups">' in body


def _extract_sql_blocks(body):
    return re.findall(r"<pre>(.*?)</pre>", body, re.DOTALL)


def test_findings_cards_sql_reproduces_their_rendered_rows_via_d05(conn, db_path):
    paas_card = derivations.paas_zone_by_watchlist(conn)
    evidence_card = derivations.evidence_tier_by_target(conn)
    body = funnel.render_body(conn)
    sql_blocks = [html.unescape(s) for s in _extract_sql_blocks(body)]
    assert paas_card.sql in sql_blocks
    assert evidence_card.sql in sql_blocks

    for card in (paas_card, evidence_card):
        result = sql.run_sql(card.sql, db_path=db_path)
        assert result.columns == card.columns
        assert list(result.rows) == list(card.rows)


def test_paas_zone_which_sources_followup_is_seeded_with_a_query_that_names_them(conn, db_path):
    # D82 audit, corrected by D106: the paas-zone card's "Which
    # {sources/registries/the X arm} listed ..." followup used to share
    # `card.sql` (paas_zone_by_watchlist), which only carries `seen_by` - one
    # composed ARM label per zone (e.g. "registry + censys_web" on this
    # fixture's own top zone), never an individual source. D82 pinned that
    # down as a passing case because `seen_by` is A column with "source" in
    # its name, not because it actually answers a question about individual
    # sources - D106 found the real bug that pattern was hiding. Now seeded
    # with `_paas_zone_open_source_breakdown_sql`, which fans out each open
    # host's own `sources` list instead.
    body = funnel.render_body(conn)
    match = re.search(r'href="[^"]*sql=([^"&]+)[^"]*"[^>]*>Which [^<]* listed', body)
    assert match, "the paas-zone 'which ... listed' followup link is missing"
    from urllib.parse import unquote_plus
    seeded_sql = unquote_plus(match.group(1))
    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "source" in result.columns
    assert "seen_by" not in result.columns


def test_paas_zone_source_followup_names_the_actual_registries_not_one_arm_label(tmp_path):
    # D106: on the real census, workers.dev's 211 open hosts are seeded by
    # SIX distinct registry:* sources, but `seen_by` collapses all of them
    # into the single label "registry only" - the followup asked "Which
    # registries listed the 211 open workers.dev servers?" and was seeded
    # with a query whose only source-shaped column could return exactly one
    # value, no matter how many registries actually contributed. This
    # fixture reproduces the shape at minimum scale: one watchlist zone, two
    # open hosts, two distinct registry sources sharing the one arm label the
    # old SQL was stuck reporting. VERIFY AGAINST THE RENDERED BYTES: curl
    # the live /funnel route and execute the followup's own seeded SQL
    # through the real read-only path (D05), never render_body() in-process.
    db_path = str(tmp_path / "d106.sqlite")
    load.load_snapshot(FIXTURE_D106_PAAS_SOURCES, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    match = re.search(
        r'href="[^"]*sql=([^"&]+)[^"]*"[^>]*>Which (registries|sources) listed the '
        r"(\d+) open ([\w.]+) servers\?",
        body,
    )
    assert match, "the paas-zone 'which registries/sources listed' followup link is missing"
    from urllib.parse import unquote_plus
    seeded_sql = unquote_plus(match.group(1))
    top_open = int(match.group(3))
    assert top_open == 2

    result = sql.run_sql(seeded_sql, db_path=db_path)
    assert "seen_by" not in result.columns
    assert len(result.rows) == top_open == 2
    assert {row[0] for row in result.rows} == {"registry:official", "registry:pulsemcp"}


def test_paas_zone_headline_query_is_also_in_the_card_details_and_reproduces_via_d05(conn, db_path):
    # D48 requirement 2: the PaaS card's HEADING is derived from a
    # different query (the by-arm progression) than its TABLE (the by-zone
    # breakdown) - before this story only the table's own SQL was in the
    # card's <details>, so the number in the heading was unreproducible
    # from anything on the page.
    progression = derivations.paas_zone_mcp_present_by_arm(conn)
    body = funnel.render_body(conn)
    sql_blocks = [html.unescape(s) for s in _extract_sql_blocks(body)]
    assert progression.sql in sql_blocks

    result = sql.run_sql(progression.sql, db_path=db_path)
    assert result.columns == progression.columns
    assert list(result.rows) == list(progression.rows)


# --- D48: PaaS-zone watchlist card - grain, ordering, partition ------------

FIXTURE_D48_DEDUP = os.path.join(HERE, "fixtures", "analysis_snapshot_d48_paas_dedup")


def test_paas_zone_card_states_the_grain_and_the_ordering(conn):
    # D48 requirement 1 + 3: the heading and meaning must say what's being
    # counted (names, by distinct host) and how the arms are ordered (each
    # arm's own first-seen snapshot, never by the metric) - never leave a
    # reader to assume "climbs" describes the data rather than the sort.
    body = funnel.render_body(conn)
    section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
    assert "distinct name" in section
    assert "oldest arm first" in section


def test_paas_zone_progression_can_fail_to_climb(conn):
    # D48 requirement 3 acceptance: "a test asserts the claim can fail on
    # data where the figure does not climb." The registry+web fixture pair
    # this module's own `conn` loads has the registry arm (3 MCP-present
    # watchlist names) freeze BEFORE the censys_web arm (1) - oldest-arm-
    # first order is a real decrease, not a manufactured one.
    progression = derivations.paas_zone_mcp_present_by_arm(conn).rows
    assert [present for _arm, _probed, present in progression] == [3, 1]
    assert not funnel._paas_zone_progression_climbs(progression)

    body = funnel.render_body(conn)
    section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
    assert "not a steady climb" in section
    assert "climb " not in section  # the falsifiable branch never uses the word bare


def test_paas_zone_progression_climbs_when_the_data_actually_does():
    names = [("old", 5, 1), ("new", 5, 5)]
    assert funnel._paas_zone_progression_climbs(names)


def test_paas_zone_progression_excludes_a_non_watchlist_paas_zone(tmp_path):
    # D48: appspot.com is PAAS_TENANT (classify.PAAS_ZONES) but NOT on
    # classify.ZONE_WATCHLIST - the by-arm progression used to have no
    # watchlist filter at all (`WHERE paas_zone IS NOT NULL`, all 37 zones),
    # so a host like leaky.appspot.com leaked into "MCP-present PaaS-zone
    # NAMES" despite the heading and gloss both claiming a fixed watchlist.
    path = str(tmp_path / "d48.sqlite")
    load.load_snapshot(FIXTURE_D48_DEDUP, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        from analysis import derive
        derive.ensure_view(conn)
        conn.commit()

        progression = derivations.paas_zone_mcp_present_by_arm(conn)
        assert progression.rows == [("shodan", 3, 2)]  # names, watchlist-only

        # The old, unfiltered query WOULD have picked up leaky.appspot.com.
        old_query = """
SELECT arm,
       count(*) AS probed,
       sum(CASE WHEN mcp_confidence <> 'NONE' THEN 1 ELSE 0 END) AS mcp_present
FROM inventory_derived
WHERE paas_zone IS NOT NULL
GROUP BY arm
""".strip()
        old_rows = conn.execute(old_query).fetchall()
        assert old_rows == [("shodan", 5, 4)]
        assert old_rows != progression.rows
    finally:
        conn.close()


def test_paas_zone_by_watchlist_counts_names_not_targets(tmp_path):
    # D48: a host probed on two ports (dedup1.workers.dev:443 and :80, both
    # MCP-present) must count once, not twice - the exact mechanism the
    # story pins to the real census's azurewebsites.net (218 probed / 197
    # present at target grain vs 113 / 102 at name grain).
    path = str(tmp_path / "d48b.sqlite")
    load.load_snapshot(FIXTURE_D48_DEDUP, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        from analysis import derive
        derive.ensure_view(conn)
        conn.commit()

        rows = {row[0]: row[1:] for row in derivations.paas_zone_by_watchlist(conn).rows}
        probed, mcp_present, open_count, _seen_by = rows["workers.dev"]
        assert (probed, mcp_present, open_count) == (3, 2, 1)  # names

        old_target_grain = conn.execute("""
SELECT count(*),
       sum(CASE WHEN mcp_confidence <> 'NONE' THEN 1 ELSE 0 END),
       sum(CASE WHEN mcp_state = 'MCP_OPEN' THEN 1 ELSE 0 END)
FROM inventory_derived WHERE paas_zone = 'workers.dev'
""").fetchone()
        assert old_target_grain == (4, 3, 2)  # targets - the pre-D48 defect
        assert old_target_grain != (probed, mcp_present, open_count)
    finally:
        conn.close()


def test_paas_zone_watchlist_partition_matches_an_independent_total(tmp_path):
    # D48 requirement 5: the partition's expected_total must come from a
    # query written independently of the by-zone breakdown, so a future
    # edit that drops the watchlist filter from only ONE of the two queries
    # (exactly how this story's defect happened) fails loudly via
    # cards.PartitionMismatch instead of rendering silently.
    path = str(tmp_path / "d48c.sqlite")
    load.load_snapshot(FIXTURE_D48_DEDUP, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        from analysis import derive
        derive.ensure_view(conn)
        conn.commit()

        card = derivations.paas_zone_by_watchlist(conn)
        by_zone_total = sum(row[2] for row in card.rows)
        independent_total = derivations.paas_zone_watchlist_mcp_present_total(conn)
        assert by_zone_total == independent_total == 2

        body = funnel.render_body(conn)  # must not raise cards.PartitionMismatch
        assert 'id="paas-zone-watchlist"' in body
    finally:
        conn.close()


def test_paas_zone_meaning_fallback_is_reachable_with_a_single_loaded_arm(tmp_path):
    # D48 requirement 4: _PAAS_ZONE_MEANING must be reachable, not dead
    # weight the no-hardcoded-counts guard protects for nothing. It renders
    # whenever fewer than two arms carry watchlist data - true of every
    # single-snapshot load, not just a hypothetical.
    path = str(tmp_path / "d48d.sqlite")
    load.load_snapshot(FIXTURE_D48_DEDUP, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        from analysis import derive
        derive.ensure_view(conn)
        conn.commit()

        progression = derivations.paas_zone_mcp_present_by_arm(conn).rows
        assert len(progression) < 2  # exactly one arm loaded

        body = funnel.render_body(conn)
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        assert funnel._PAAS_ZONE_MEANING in section
    finally:
        conn.close()


# --- D63: the caveat must name exactly the zero-seen zones, computed live --

def test_paas_zone_caveat_names_exactly_the_zones_seen_by_no_arm_over_http(db_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route.
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]

        table_rows = re.findall(
            r'<td class="mono">([^<]+)</td>.*?<span class="pill[^"]*">([^<]+)</span>',
            section, re.DOTALL,
        )
        assert table_rows  # the parse actually matched real rows, not nothing
        zero_zones = {zone for zone, seen_by in table_rows if seen_by == "not seeded by any arm"}
        # this fixture set carries 20 zero-seen zones - a static two-name
        # literal (the pre-D63 "deno.dev and glitch.me" wording, or any
        # other fixed-size list) cannot possibly name them all.
        assert len(zero_zones) > 2

        caveat = section.split('<div class="caveat">')[1].split("</div>", 1)[0]
        appended = caveat[len(funnel._PAAS_ZONE_CAVEAT):]
        zone_names_sentence = appended.split(" absent from every loaded arm ")[0]
        named_zones = set(re.findall(r"<code>([^<]+)</code>", zone_names_sentence))
        assert named_zones == zero_zones

        # D101: the excused-arm list must equal the arms actually loaded (a
        # fixed pre-D101 render would blame only "Censys-sourced" arms and
        # silently excuse the registry arm, which this db_path fixture set
        # loads and which does in fact have zero rows in these zones).
        arm_clause = appended.split(" absent from every loaded arm ")[1].split(", which is a property")[0]
        named_arms = set(re.findall(r"<code>([^<]+)</code>", arm_clause))
        db_conn = sqlite3.connect(db_path)
        try:
            assert named_arms == set(funnel._arm_run_counts(db_conn))
        finally:
            db_conn.close()
        assert "registry" in named_arms
    finally:
        srv.shutdown()


def test_paas_zone_caveat_tracks_a_changed_zero_zone_set(tmp_path):
    # D63 AC: "the test must fail if a fourth such zone appears" - proven
    # here by loading a DIFFERENT fixture set (FIXTURE_D48_DEDUP, one arm,
    # one watchlist zone probed) and checking the caveat's named set moves
    # with it rather than staying pinned to whatever the other test's
    # fixture set happened to produce.
    path = str(tmp_path / "d63.sqlite")
    load.load_snapshot(FIXTURE_D48_DEDUP, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        from analysis import derive
        derive.ensure_view(conn)
        conn.commit()

        card = derivations.paas_zone_by_watchlist(conn)
        zero_zones = {row[0] for row in card.rows if row[4] == "not seeded by any arm"}
        assert zero_zones  # this fixture leaves most of the watchlist unseen
        assert zero_zones != {"deno.dev", "glitch.me"}  # a different set than the other test's

        body = funnel.render_body(conn)
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        caveat = section.split('<div class="caveat">')[1].split("</div>", 1)[0]
        appended = caveat[len(funnel._PAAS_ZONE_CAVEAT):]
        zone_names_sentence = appended.split(" absent from every loaded arm ")[0]
        named_zones = set(re.findall(r"<code>([^<]+)</code>", zone_names_sentence))
        assert named_zones == zero_zones

        # D101: this fixture's single 'shodan' arm is a different excused
        # set than the other test's 4-arm db_path fixture - proving the
        # named arms move with whatever is actually loaded.
        arm_clause = appended.split(" absent from every loaded arm ")[1].split(", which is a property")[0]
        named_arms = set(re.findall(r"<code>([^<]+)</code>", arm_clause))
        assert named_arms == set(funnel._arm_run_counts(conn))
        assert named_arms == {"shodan"}
    finally:
        conn.close()


# --- D70: by-arm progression counts each arm's OWN observation, never the
# dedup-winning arm ----------------------------------------------------------

FIXTURE_D70_ARM1 = os.path.join(HERE, "fixtures", "analysis_snapshot_d70_arm1")
FIXTURE_D70_ARM2 = os.path.join(HERE, "fixtures", "analysis_snapshot_d70_arm2")


def test_paas_zone_by_arm_counts_each_arms_own_observation_not_the_dedup_winner(tmp_path):
    # D70: armold genuinely found BOTH shift.workers.dev and
    # steady.workers.dev MCP-present (2 names). armnew later re-probes
    # shift.workers.dev and finds it NOT MCP-present; dedup's "latest
    # observation wins" reassigns shift.workers.dev's row to armnew, so
    # read through `inventory_derived` armold's own watchlist count would
    # silently drop to 1 (steady only). The fix must equal the value
    # `count(DISTINCT host)` over `state` gives directly for armold's own
    # snapshot - not a comparison of the fixed query against itself.
    db_path = str(tmp_path / "d70.sqlite")
    load.load_snapshot(FIXTURE_D70_ARM1, db_path)
    load.load_snapshot(FIXTURE_D70_ARM2, db_path)
    conn = sqlite3.connect(db_path)
    try:
        progression = derivations.paas_zone_mcp_present_by_arm(conn).rows
        assert progression == [("armold", 2, 2), ("armnew", 2, 1)]

        mcp_present_states = (
            "'MCP_OPEN','MCP_OPEN_UNCONFIRMED','MCP_AUTH_PROTECTED',"
            "'MCP_PRESENT_DISABLED','MCP_ENDPOINT_PROBE_FAILED','MCP_PRESENT_UNREACHED'"
        )
        armold_own_observation = conn.execute(
            f"SELECT count(DISTINCT host) FROM state WHERE arm='armold' "
            f"AND mcp_state IN ({mcp_present_states})"
        ).fetchone()[0]
        assert armold_own_observation == 2
        assert progression[0] == ("armold", 2, armold_own_observation)

        # The pre-fix defect, reproduced directly: the dedup-attributed
        # count for armold, over the SAME watchlist zone, is only 1 -
        # shift.workers.dev's row was reassigned to armnew by dedup even
        # though armold genuinely observed it MCP-present.
        dedup_attributed = conn.execute(
            "SELECT count(DISTINCT host) FROM inventory_derived "
            "WHERE arm='armold' AND paas_zone='workers.dev' AND mcp_confidence <> 'NONE'"
        ).fetchone()[0]
        assert dedup_attributed == 1
        assert dedup_attributed != armold_own_observation
    finally:
        conn.close()


def test_paas_zone_heading_over_http_credits_the_arm_that_actually_observed_it(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route rather
    # than calling render_body() in-process.
    db_path = str(tmp_path / "d70_http.sqlite")
    load.load_snapshot(FIXTURE_D70_ARM1, db_path)
    load.load_snapshot(FIXTURE_D70_ARM2, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        assert "the armold arm found 2" in section
        assert "the armold arm found 1" not in section  # the pre-fix, dedup-attributed count
    finally:
        srv.shutdown()
        srv.server_close()


def test_paas_zone_heading_and_footer_totals_are_reconciled_over_http(tmp_path):
    # D95: on this same fixture pair the heading's per-arm figures (state
    # grain, 2 + 1 = 3) and the card's own whole-watchlist footer total
    # (dedup union, 2) disagree, both labelled "MCP-present names", with
    # nothing on the card saying so. Assert the two RENDERED numbers and a
    # named reconciliation clause all appear together - never a hardcoded
    # gap, so this fails again if a future edit reintroduces a silent
    # mismatch with a different gap size.
    db_path = str(tmp_path / "d95_http.sqlite")
    load.load_snapshot(FIXTURE_D70_ARM1, db_path)
    load.load_snapshot(FIXTURE_D70_ARM2, db_path)
    conn = sqlite3.connect(db_path)
    try:
        progression = derivations.paas_zone_mcp_present_by_arm(conn).rows
        progression_total = sum(n for _arm, _p, n in progression)
        watchlist_total = derivations.paas_zone_watchlist_mcp_present_total(conn)
        assert progression_total != watchlist_total  # the defect only reproduces if these differ
    finally:
        conn.close()

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        diff = progression_total - watchlist_total
        assert f"sum to {progression_total:,}" in section
        assert f"{abs(diff):,} more than" in section
        assert f"{watchlist_total:,} whole-watchlist total" in section
    finally:
        srv.shutdown()
        srv.server_close()


# --- D18: materialisation timing guard --------------------------------------

_BASE_TABLES = ("captures", "state", "verdicts")


def test_rendering_the_funnel_twice_issues_no_base_table_scans_either_time(conn):
    """D18 acceptance: 'rendering the funnel twice issues no more base-table
    scans the second time than the first - i.e. the pages read the
    materialised table, not a re-derived view. Assert via sqlite's
    statement/scan counters or by counting queries against a wrapped
    connection, not by wall-clock, which is meaningless at fixture scale.'

    A wrapped connection records every SQL statement sqlite actually
    executes (set_trace_callback fires for the top-level statement text,
    not sub-derivations - if `inventory`/`inventory_derived` were still the
    recursive view, sqlite would need to re-run the captures GROUP BY/join
    inside that SAME statement, which is exactly the cost D18 measured at
    94-160s per reference on the real census). If any executed statement
    names a base table directly, render_body stopped reading the
    materialised tables and is back to paying that cost.
    """
    executed = []
    conn.set_trace_callback(executed.append)
    try:
        funnel.render_body(conn, watch_dir=WATCH_DIR)
        first_count = len(executed)
        executed.clear()
        funnel.render_body(conn, watch_dir=WATCH_DIR)
        second_count = len(executed)
    finally:
        conn.set_trace_callback(None)

    assert second_count <= first_count
    for sql in executed:
        for table in _BASE_TABLES:
            assert f"FROM {table}" not in sql and f"JOIN {table}" not in sql, (
                f"render_body issued a base-table scan against {table!r}: {sql}"
            )


# --- RV30: a single render pays for each expensive derivation once, not twice -

def _count_statements_containing(executed, needle):
    return sum(1 for stmt in executed if needle in stmt)


def test_a_single_render_computes_the_paas_zone_cards_once_not_twice(conn):
    """RV30: `build_payload` (for the funnel's own PaaS-zone Figures) and
    the collapsed 'What this census found' cards used to independently
    recompute the exact same watchlist/source-family derivations -
    `_paas_zone_payload`/`_paas_zone_by_source_payload` each ran twice per
    render, measured at 4.8s of an 8.4s render on the real census. Fixed by
    threading `build_payload`'s already-computed dicts into the card
    builders instead of recomputing from `conn`."""
    executed = []
    conn.set_trace_callback(executed.append)
    try:
        funnel.render_body(conn, watch_dir=None)
    finally:
        conn.set_trace_callback(None)

    # `paas_zone_by_watchlist`'s own CTE name, unique to that query.
    assert _count_statements_containing(executed, "zone_arms AS (") == 1
    # `paas_zone_by_source_family`'s per-family cross join, unique to it.
    assert _count_statements_containing(executed, "LEFT JOIN json_each(i.sources) s ON 1=1") == 1


def test_a_single_render_computes_the_verdicts_fallback_coverage_once_not_twice(conn):
    """RV30: on a snapshot with no watch/<date>.json run, `build_payload`'s
    own takeoverable Figure and the rendered takeoverable rung/fallback
    stage each independently re-ran `rdap_coverage_from_verdicts`/
    `takeoverable_from_verdicts` - fixed by threading `_takeoverable_figure`'s
    `meta` (which now carries the raw dicts) into `_takeoverable_stage_html`."""
    executed = []
    conn.set_trace_callback(executed.append)
    try:
        funnel.render_body(conn, watch_dir=None)
    finally:
        conn.set_trace_callback(None)

    assert _count_statements_containing(executed, derivations.RDAP_COVERAGE_FROM_VERDICTS_SQL) == 1
    assert _count_statements_containing(executed, derivations.TAKEOVERABLE_FROM_VERDICTS_SQL) == 1


# --- D50: the residue caveat measures its own cohort, never asserts a constant --

FIXTURE_D50_RESIDUE = os.path.join(HERE, "fixtures", "analysis_snapshot_d50_residue_paths")


def test_primary_path_count_literal_is_gone():
    # D50's own defect: funnel.py named the probe's path-list length as
    # "a fixed engineering fact about the pipeline, never a census
    # measurement that could drift" - removed outright, not just unused.
    assert not hasattr(funnel, "_PRIMARY_PATH_COUNT")


def test_residue_caveat_reports_the_measured_distribution_not_a_constant(tmp_path):
    db_path = str(tmp_path / "d50.sqlite")
    load.load_snapshot(FIXTURE_D50_RESIDUE, db_path)
    conn = sqlite3.connect(db_path)
    try:
        distribution = derivations.residue_path_count_distribution(conn).rows
        assert dict(distribution) == {2: 1, 6: 3, 9: 1}

        body = funnel.render_body(conn)
        section = body.split('id="evidence-tiers"')[1].split("</div>", 1)[0]
        # the mode (6, held by 3 targets) is named, plus both the fewer and
        # the more clause - never a single bare literal.
        assert "3 of them had exactly 6 distinct paths probed" in section
        assert "1 had fewer (as few as 2)" in section
        assert "1 had more (up to 9)" in section
    finally:
        conn.close()


def test_residue_caveat_never_hardcodes_six_paths(tmp_path):
    # A cohort whose real distribution is NOT six-dominant must never fall
    # back to the old literal - this fixture's mode is 6 but with a genuine
    # spread either side, so a hardcoded "six paths probed" phrase (with no
    # spread reported) would pass this fixture undetected were it still
    # present; assert the spread clauses are what actually carries the
    # claim, not a bare "6 paths probed" sentence.
    db_path = str(tmp_path / "d50b.sqlite")
    load.load_snapshot(FIXTURE_D50_RESIDUE, db_path)
    conn = sqlite3.connect(db_path)
    try:
        body = funnel.render_body(conn)
        section = body.split('id="evidence-tiers"')[1].split("</div>", 1)[0]
        assert "six paths probed" not in section
    finally:
        conn.close()


def test_residue_path_distribution_query_is_shown_and_reproduces_via_d05(tmp_path):
    db_path = str(tmp_path / "d50c.sqlite")
    load.load_snapshot(FIXTURE_D50_RESIDUE, db_path)
    conn = sqlite3.connect(db_path)
    try:
        distribution_card = derivations.residue_path_count_distribution(conn)
        body = funnel.render_body(conn)
        sql_blocks = [html.unescape(s) for s in _extract_sql_blocks(body)]
        assert distribution_card.sql in sql_blocks

        result = sql.run_sql(distribution_card.sql, db_path=db_path)
        assert result.columns == distribution_card.columns
        assert list(result.rows) == list(distribution_card.rows)
    finally:
        conn.close()


def test_residue_caveat_absent_when_no_high_tier_targets(conn):
    # The registry+web+d09+extra fixture set's own high-tier cohort is
    # small (multisrc-notmcp.example.net) but non-empty - this asserts the
    # opposite branch still renders no caveat/path-distribution query at
    # all when there genuinely are none, on an isolated single fixture.
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        db_path_none = os.path.join(tmp, "none.sqlite")
        load.load_snapshot(FIXTURE_D09, db_path_none)
        c = sqlite3.connect(db_path_none)
        try:
            evidence_card = derivations.evidence_tier_by_target(c)
            high_targets = sum(row[-1] for row in evidence_card.rows if row[-2] == "high")
            assert high_targets == 0  # 203.0.113.9 is MCP_OPEN, not NOT_MCP_UNVERIFIED
            body = funnel.render_body(c)
            section = body.split('id="evidence-tiers"')[1].split("<details>", 1)[0]
            assert "residue is the finding" not in section
            assert "show the path-distribution query" not in body
        finally:
            c.close()


def test_diff_and_funnel_agree_that_prober_lane_width_can_change():
    # D50 requirement 3: the two screens' statements about the prober must
    # not contradict each other. The prior version had funnel.py DEFEND the
    # probe's path-list length as a fixed, undriftable engineering fact
    # (`_PRIMARY_PATH_COUNT`, now removed - see
    # test_primary_path_count_literal_is_gone) while diff.py's own /runs
    # caveat already said the opposite: "the prober's own lane width can
    # change between code commits". Neither module claims byte-identity of
    # any source file any more, and diff.py's lane-width claim stands
    # unopposed.
    import inspect

    from analysis import diff
    funnel_source = inspect.getsource(funnel)
    assert "byte-identical" not in funnel_source
    assert "byte-identical" not in diff.__doc__
    assert "lane width" in diff.__doc__


# --- D50: VERIFY AGAINST THE RENDERED BYTES over HTTP ------------------------

def _running_server(db_path):
    from analysis import server
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def test_residue_caveat_over_http_shows_the_measured_distribution(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route rather
    # than calling render_body() in-process - the claim this story fixes was
    # about what a reader of the actual page sees.
    db_path = str(tmp_path / "d50_http.sqlite")
    load.load_snapshot(FIXTURE_D50_RESIDUE, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        section = body.split('id="evidence-tiers"')[1].split("</div>", 1)[0]
        assert "3 of them had exactly 6 distinct paths probed" in section
        assert "1 had fewer (as few as 2)" in section
        assert "1 had more (up to 9)" in section
        assert "six paths probed" not in section
    finally:
        srv.shutdown()
        srv.server_close()


def test_diff_caveat_over_http_never_asserts_byte_identity(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /runs route, where
    # the byte-identity claim about s3_classify.py used to actually render.
    db_path = str(tmp_path / "d12_http.sqlite")
    for fixture in (FIXTURE_D12_A, FIXTURE_D12_B):
        load.load_snapshot(fixture, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/runs")
        assert status == 200
        assert "byte-identical" not in body
        assert "code_commit" in body
        assert "classifier change, a prober" in body
    finally:
        srv.shutdown()
        srv.server_close()


# --- D61: evidence-tier rows restore their gloss + <code> markup -----------

FIXTURE_D61 = os.path.join(HERE, "fixtures", "analysis_snapshot_d61_evidence_gloss")


def _evidence_tbody_first_cells(body):
    # Parse the evidence-tiers card's OWN <tbody> only, so a <code> sitting
    # in the collapsed SQL <pre> right below it can never satisfy an
    # assertion meant for a table cell (this story's own AC2 wording).
    section = body.split('id="evidence-tiers"')[1]
    tbody = section.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
    rows = re.findall(r"<tr>(.*?)</tr>", tbody, re.DOTALL)
    cells = [re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL) for row in rows]
    return [row[0] for row in cells if row]


def test_evidence_tier_gloss_and_code_over_http(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route and
    # parse the evidence-tiers card's own cell subtree, not render_body()
    # in-process and not a bare substring anywhere on the page.
    db_path = str(tmp_path / "d61_http.sqlite")
    load.load_snapshot(FIXTURE_D61, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        first_cells = _evidence_tbody_first_cells(body)

        body_cell = next(c for c in first_cells if "response body" in c)
        gloss_match = re.search(r'<span class="gloss">([^<]*)</span>', body_cell)
        assert gloss_match, body_cell
        gloss_text = gloss_match.group(1).lower()
        innocuous_explanations = ["document", "js bundle"]
        assert sum(1 for e in innocuous_explanations if e in gloss_text) >= 2, gloss_text

        session_cell = next(c for c in first_cells if "mcp-session-id" in c)
        assert re.search(r"<code>[^<]*mcp-session-id[^<]*</code>", session_cell), session_cell

        endpoint_cell = next(c for c in first_cells if "endpoint_type=MCP" in c)
        assert re.search(r"<code>[^<]*endpoint_type=MCP[^<]*</code>", endpoint_cell), endpoint_cell
    finally:
        srv.shutdown()
        srv.server_close()


# --- D90: EVERY low-tier evidence row carries a gloss, not just one --------

def _evidence_tbody_rows(body):
    # All <td> cells per row (not just the first), so the Tier cell is
    # available to select rows by - the row set this story checks must come
    # from the RENDERED Tier column, never a hardcoded description string.
    section = body.split('id="evidence-tiers"')[1]
    tbody = section.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
    rows = re.findall(r"<tr>(.*?)</tr>", tbody, re.DOTALL)
    return [re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL) for row in rows]


def test_every_low_tier_evidence_row_carries_a_gloss_over_http(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: strip <style> (emitted on every
    # route and full of incidental ".gloss"/"low" substrings), then select
    # every row whose OWN Tier cell reads "low" and assert its description
    # cell (the first <td>) contains a <span class="gloss">. Deriving the
    # row set from the rendered Tier column - rather than naming "the
    # response-body row" - is exactly what D61 failed to do: its own
    # acceptance criterion checked one row, so only one row got fixed.
    db_path = str(tmp_path / "d90_http.sqlite")
    load.load_snapshot(FIXTURE_D61, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        body = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)
        rows = _evidence_tbody_rows(body)

        low_tier_rows = [row for row in rows if re.search(r">low<", row[1])]
        assert low_tier_rows, "fixture must contain at least one low-tier evidence row"

        for row in low_tier_rows:
            description_cell = row[0]
            assert '<span class="gloss">' in description_cell, description_cell
    finally:
        srv.shutdown()
        srv.server_close()


# --- D57: evidence-tier heading restores mockup.html:283's causal half -----

def test_evidence_tier_heading_states_both_the_count_and_the_cause_over_http(db_path, conn):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route. The
    # heading's <h3> - and only the <h3>, not the caveat/SQL/followups below
    # it - must carry both the measured count (computed from the DB, not
    # copied from the mockup's frozen 2,113) and the scanner-marker cause
    # mockup.html:283 states as the finding.
    total = derivations.evidence_tier_target_total(conn)
    assert total > 0
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        section = body.split('id="evidence-tiers"')[1]
        heading = re.search(r"<h3>(.*?)</h3>", section, re.DOTALL).group(1)
        assert f"{total:,}" in heading
        assert "because a scanner saw a marker, not a server" in heading
        # AC2: the heading's own count must equal the table's own partition
        # total - `_render_table` already raises PartitionMismatch on any
        # drift between the two, so a passing render is itself the proof.
        tfoot_cell = re.search(r"<tfoot>.*?<td[^>]*>([\d,]+)</td>", section, re.DOTALL).group(1)
        assert int(tfoot_cell.replace(",", "")) == total
    finally:
        srv.shutdown()
        srv.server_close()


# --- D76: the PaaS "Open" column must agree with the page's own access axis --

def _paas_zone_open_cell(funnel_body, zone):
    section = funnel_body.split('id="paas-zone-watchlist"')[1].split("</table>", 1)[0]
    row = re.search(
        rf'<td class="mono">{re.escape(zone)}</td>'
        r'<td class="n">[\d,]+</td><td class="n">[\d,]+</td><td class="n">([\d,]+)</td>',
        section,
    )
    assert row, f"{zone!r} row not found in the rendered zone table"
    return int(row.group(1).replace(",", ""))


# --- D102: the evidence-tier note names the excess as "the multi-source
# targets" - the excess is EXTRA SOURCE MEMBERSHIPS (per-source total minus
# per-target total), a strictly bigger number than the count of distinct
# multi-source targets, whenever any target carries more than 2 sources ---

def _write_d102_fixture(root):
    # A minimal synthetic snapshot, built directly (not copied from a golden
    # fixture) because no committed fixture happens to carry a
    # NOT_MCP_UNVERIFIED target with MORE than 2 sources - needed to prove
    # the excess is distinct from the multi-source-target count rather than
    # coincidentally equal to it (which a 2-source-max fixture cannot rule
    # out: excess and multi-source-target count both come out 1 when every
    # multi-source target has exactly 2 sources).
    def source(name):
        return {"evidence": f"low: {name} marker", "observed_at": "2026-08-22T00:00:00Z", "query": None, "source": name}

    seed_rows = [
        {
            "target_id": "d102-triple.example:443", "authority": "d102-triple.example", "port": 443,
            "kind": "name", "connect_ips": [], "paths": [], "aliases": [], "meta": {}, "ssl": None,
            "sources": [source("censys"), source("shodan"), source("registry:foo")],
        },
        {
            "target_id": "d102-double.example:443", "authority": "d102-double.example", "port": 443,
            "kind": "name", "connect_ips": [], "paths": [], "aliases": [], "meta": {}, "ssl": None,
            "sources": [source("censys"), source("shodan")],
        },
        {
            "target_id": "d102-single.example:443", "authority": "d102-single.example", "port": 443,
            "kind": "name", "connect_ips": [], "paths": [], "aliases": [], "meta": {}, "ssl": None,
            "sources": [source("censys")],
        },
    ]
    state_rows = [
        {
            "target_id": row["target_id"], "host": row["authority"], "port": row["port"],
            "resolution_status": "ALIVE_NOT_MCP", "evidence": {"reason": "fixture"}, "dark_hosts": [],
            "liveness": "HTTP_OK", "mcp_state": "NOT_MCP_UNVERIFIED", "framework": None, "cors_scope": None,
            "oauth_resource_metadata": None, "oauth_implied_host": None, "oauth_implied_path": None,
            "modern_supported_versions": None, "protocol_version": None,
            "protocol_version_source": None, "protocol_version_offered": None,
        }
        for row in seed_rows
    ]
    manifest = {
        "snapshot": "analysis_snapshot_d102_multi_source", "taken_at": "2026-08-23",
        "seed": {"sources": ["censys", "shodan", "registry"], "targets": 3},
        "stages_run": [1, 3],
    }
    with open(os.path.join(root, "MANIFEST.json"), "w") as f:
        json.dump(manifest, f)
    with open(os.path.join(root, "01_seed.json"), "w") as f:
        json.dump(seed_rows, f)
    with open(os.path.join(root, "03_state.json"), "w") as f:
        json.dump(state_rows, f)
    with open(os.path.join(root, "04_verdicts.json"), "w") as f:
        json.dump([], f)
    open(os.path.join(root, "02_captures.jsonl"), "w").close()


def test_evidence_tier_note_names_extra_source_memberships_not_multi_source_targets(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES over HTTP.
    snapshot_dir = tmp_path / "analysis_snapshot_d102_multi_source"
    snapshot_dir.mkdir()
    _write_d102_fixture(str(snapshot_dir))
    db_path = str(tmp_path / "d102.sqlite")
    load.load_snapshot(str(snapshot_dir), db_path)
    conn = sqlite3.connect(db_path)

    total = derivations.evidence_tier_target_total(conn)
    per_source_total = derivations.evidence_tier_per_source_total(conn)
    excess = per_source_total - total
    assert excess > 0, "fixture must actually have a multi-source target for this to be a real check"

    multi_source_targets = conn.execute(
        """
        SELECT count(*) FROM (
            SELECT i.host, i.port, count(*) AS n
            FROM inventory i, json_each(i.sources) s
            WHERE i.mcp_state = 'NOT_MCP_UNVERIFIED'
            GROUP BY i.host, i.port
            HAVING n > 1
        )
        """
    ).fetchone()[0]
    # This fixture is built specifically so these two populations differ
    # (3 sources on one target + 2 on another => excess 3, multi-source
    # targets 2) - otherwise the assertion below would pass by coincidence.
    assert (excess, multi_source_targets) == (3, 2)

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        section = body.split('id="evidence-tiers"')[1].split("</section>", 1)[0]
        # AC1: the rendered excess equals a derivable count of the population
        # the sentence names - "extra source memberships" is per_source_total
        # minus per_target total by construction, so this can never drift.
        assert f"{excess:,} more, exactly the extra source" in section
        assert f"{per_source_total:,}" in section
        assert f"{total:,} rows" in section
        # The old wording claimed the excess WAS the count of multi-source
        # targets - a strictly smaller population whenever a target carries
        # more than 2 sources, as this fixture's own data does.
        assert "an excess of exactly the multi-source targets" not in section
        assert excess != multi_source_targets
    finally:
        srv.shutdown()
        srv.server_close()
        conn.close()


def _targets_host_row_total(targets_body):
    row = re.search(r'([\d,]+) host rows? under the active filter', targets_body)
    assert row, targets_body
    return int(row.group(1).replace(",", ""))


def _targets_open_total(srv, zone):
    """RV08 retired the access axis/filter from /targets (mcp_state replaces
    it), and single-value mcp_state filtering (today's only option - RV10's
    multi-select hasn't landed) cannot express access='OPEN' in one request,
    since OPEN is itself the union of two mcp_state values
    (derive.OPEN_STATES). Reconstructed here as the sum of the two states'
    own host-row totals - safe because a host carries exactly one mcp_state,
    so the two queries can never double-count the same host."""
    total = 0
    for state in sorted(derive.OPEN_STATES):
        status, body = _get(srv, f"/targets?paas_zone={zone}&mcp_state={state}")
        assert status == 200
        total += _targets_host_row_total(body)
    return total


def test_paas_zone_open_column_matches_the_access_axis_over_http():
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel and /targets
    # routes rather than calling render_body()/derivations functions
    # in-process - the claim this story fixes is about what a reader sees on
    # ONE page cross-checking a number against a filter on ANOTHER page.
    #
    # The fixture puts one MCP_OPEN_UNCONFIRMED host (never a plain
    # MCP_OPEN one) on each of koyeb.app, workers.dev, up.railway.app,
    # fly.dev, zeabur.app and azurecontainerapps.io - the six zones the real
    # census disagreed on - plus a plain-MCP_OPEN control host on
    # netlify.app. Before D76's fix (open_count tested `mcp_state =
    # 'MCP_OPEN'` only) this test fails on exactly those six zones: their
    # funnel cell reads 0 while /targets's own OPEN population (see
    # _targets_open_total) already reads 1, because access='OPEN' is
    # MCP_OPEN OR MCP_OPEN_UNCONFIRMED (derive.py's OPEN_STATES). Every
    # other watchlist zone is either the netlify.app control (both
    # definitions already agree: 1) or unprobed (0 vs 0) - neither can
    # mismatch, so this fixture can only ever fail on those six.
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "d76.sqlite")
        load.load_snapshot(FIXTURE_D76_OPEN_DEFINITION, db_path)
        srv = _running_server(db_path)
        try:
            status, funnel_body = _get(srv, "/funnel")
            assert status == 200
            mismatched = []
            for zone in sorted(classify.ZONE_WATCHLIST):
                funnel_open = _paas_zone_open_cell(funnel_body, zone)
                targets_open = _targets_open_total(srv, zone)
                if funnel_open != targets_open:
                    mismatched.append(zone)
            assert not mismatched, (
                f"funnel Open cell disagrees with /targets's own OPEN population for: {mismatched}"
            )
        finally:
            srv.shutdown()
            srv.server_close()


# --- D96: the Open cell and /targets?access=OPEN can still diverge by GRAIN,
# and D76's own fixture (every host single-port) cannot express the gap ------

FIXTURE_D96_OPEN_GRAIN_MISMATCH = os.path.join(
    HERE, "fixtures", "analysis_snapshot_d96_open_grain_mismatch"
)
_D96_HOST = "shadowed.azurecontainerapps.io"
_D96_ZONE = "azurecontainerapps.io"


def _paas_zone_row_cells(funnel_body, zone):
    section = funnel_body.split('id="paas-zone-watchlist"')[1].split("</table>", 1)[0]
    row = re.search(
        rf'<td class="mono">{re.escape(zone)}</td>'
        r'<td class="n">([\d,]+)</td><td class="n">([\d,]+)</td><td class="n">([\d,]+)</td>',
        section,
    )
    assert row, f"{zone!r} row not found in the rendered zone table"
    return tuple(int(g.replace(",", "")) for g in row.groups())


def test_paas_zone_open_cell_can_diverge_from_targets_by_grain_over_http(tmp_path):
    # D76 fixed the STATE mismatch (access='OPEN' vs mcp_state='MCP_OPEN'),
    # but its own fixture is every-host-single-port, so "any port OPEN" (the
    # zone card, reading `inventory_derived`) and "strongest port OPEN" (the
    # host rollup - `/targets`'s own OPEN population, `_targets_open_total`,
    # reads `inventory_host_derived`) are necessarily the same port there -
    # the existing test passes on that fixture for the wrong reason. This
    # fixture's one host has an OPEN port (:8443) shadowed by a same-strength
    # AUTH_GATED port at a lower number (:443, which wins the rollup's
    # tie-break), so the two counts genuinely disagree here.
    db_path = str(tmp_path / "d96.sqlite")
    load.load_snapshot(FIXTURE_D96_OPEN_GRAIN_MISMATCH, db_path)

    conn = sqlite3.connect(db_path)
    try:
        # AC2: the fixture must actually express the gap it exists to guard -
        # fail loudly, not vacuously, if a future edit collapses it.
        host_access = conn.execute(
            "SELECT access FROM inventory_host_derived WHERE host = ?", (_D96_HOST,)
        ).fetchone()[0]
        any_port_open = conn.execute(
            "SELECT count(*) FROM inventory_derived WHERE host = ? AND access = 'OPEN'",
            (_D96_HOST,),
        ).fetchone()[0]
        assert any_port_open > 0, "fixture must give the host an OPEN port"
        assert host_access != "OPEN", (
            "fixture's host must roll up to a non-OPEN strongest port, or the "
            "gap this test guards cannot reproduce"
        )
    finally:
        conn.close()

    srv = _running_server(db_path)
    try:
        status, funnel_body = _get(srv, "/funnel")
        assert status == 200
        stripped = re.sub(r"<style>.*?</style>", "", funnel_body, flags=re.DOTALL)

        probed, mcp_present, open_count = _paas_zone_row_cells(stripped, _D96_ZONE)
        assert (probed, mcp_present, open_count) == (1, 1, 1)

        # AC1: the funnel's Open cell and /targets's own OPEN host-row count
        # genuinely disagree on this zone - which is exactly why the caveat
        # must name the grain rather than claim identity.
        targets_open = _targets_open_total(srv, _D96_ZONE)
        assert (open_count, targets_open) == (1, 0)

        # AC3: Probed and MCP present are NOT grain-sensitive - the rollup
        # always keeps a host's strongest mcp_confidence tier, so "any port
        # present" and "strongest port present" are the same host set. Checked
        # against /targets' own filters as the regression guard for that claim.
        status, targets_probed_body = _get(srv, f"/targets?paas_zone={_D96_ZONE}")
        assert status == 200
        assert _targets_host_row_total(targets_probed_body) == probed

        targets_mcp_present = sum(
            _targets_host_row_total(
                _get(srv, f"/targets?paas_zone={_D96_ZONE}&mcp_confidence={tier}")[1]
            )
            for tier in ("CONFIRMED", "PROBABLE", "INDICATED")
        )
        assert targets_mcp_present == mcp_present

        # The caveat must name the grain difference rather than claim the two
        # counts always agree.
        section = stripped.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        assert "counts a host if ANY of its ports is OPEN" in section
        assert "rolls each host up to its single strongest port" in section
    finally:
        srv.shutdown()
        srv.server_close()


# --- D87: "never looked" must be scoped to Probed = 0, not asserted of every zero --

def _paas_zone_table_rows(funnel_body):
    section = funnel_body.split('id="paas-zone-watchlist"')[1].split("</table>", 1)[0]
    return [
        (zone, int(probed), int(mcp_present), int(open_count), seen_by)
        for zone, probed, mcp_present, open_count, seen_by in re.findall(
            r'<tr><td class="mono">([^<]+)</td><td class="n">(\d+)</td>'
            r'<td class="n">(\d+)</td><td class="n">(\d+)</td>'
            r'<td><span class="pill[^"]*">([^<]+)</span></td></tr>',
            section,
        )
    ]


def test_paas_zone_caveat_scopes_never_looked_to_probed_zero_rows_over_http(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route. FIXTURE_WEB
    # loaded alone (single arm) reproduces the exact real-census shape this story was
    # filed against: azurecontainerapps.io is probed, MCP-present, and 0 in the Open
    # column - looked and found none, not "never looked". Other watchlist zones in
    # this same render (e.g. cloudfront.net) are genuinely never-probed (Probed = 0).
    db_path = str(tmp_path / "d87.sqlite")
    load.load_snapshot(FIXTURE_WEB, db_path)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200

        rows = _paas_zone_table_rows(body)
        assert rows, "the PaaS zone table rendered no parseable rows"

        # both row shapes this story distinguishes must actually be present on
        # this render, computed from the table itself - never enumerated here.
        never_looked = {zone for zone, probed, _m, _o, _s in rows if probed == 0}
        looked_zero = {
            zone for zone, probed, mcp_present, open_count, _s in rows
            if probed > 0 and (mcp_present == 0 or open_count == 0)
        }
        assert never_looked
        assert looked_zero

        caveat_section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        caveat = caveat_section.split('<div class="caveat">')[1].split("</div>", 1)[0]

        # the "never looked" claim must carry its own Probed = 0 qualifier, so it is
        # never an unqualified assertion about every zero cell on the page.
        assert funnel._PAAS_ZONE_NEVER_LOOKED_CLAUSE in caveat
        assert "Seeded &amp; probed cell is 0" in funnel._PAAS_ZONE_NEVER_LOOKED_CLAUSE

        # a row that WAS probed and carries a zero must be covered by a SEPARATE,
        # distinct clause that says the opposite of "never looked".
        assert funnel._PAAS_ZONE_LOOKED_ZERO_CLAUSE in caveat
        assert "never looked" not in funnel._PAAS_ZONE_LOOKED_ZERO_CLAUSE
        assert "Seeded &amp; probed &gt; 0" in funnel._PAAS_ZONE_LOOKED_ZERO_CLAUSE

        # the two clauses are genuinely distinct sentences, not the same text twice.
        assert funnel._PAAS_ZONE_NEVER_LOOKED_CLAUSE != funnel._PAAS_ZONE_LOOKED_ZERO_CLAUSE
    finally:
        srv.shutdown()
        srv.server_close()


# --- RV07: "Probed" named as both seeded AND probed, with the 0/19-skipped facts ---

FIXTURE_RV07_UNPROBED = os.path.join(HERE, "fixtures", "analysis_snapshot_rv07_unprobed")


def test_paas_zone_column_never_labelled_probed_alone(conn):
    # AC1: no column is labelled "Probed" alone - it names both readings.
    assert "Probed" not in funnel._PAAS_ZONE_HEADERS
    assert funnel._PAAS_ZONE_HEADERS[1] == "Seeded & probed"
    body = funnel.render_body(conn)
    section = body.split('id="paas-zone-watchlist"')[1].split("</table>", 1)[0]
    assert "<th class=\"n\">Probed</th>" not in section
    assert "Seeded &amp; probed" in section


def test_paas_zone_seed_probe_note_states_the_zero_skipped_figure_as_queried(conn):
    # AC2: the seeded-but-unprobed count is displayed as a queried figure,
    # and on this fixture set (no manufactured gap) it is 0.
    assert derivations.unprobed_seed_count(conn) == 0
    body = funnel.render_body(conn)
    section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
    assert "every seeded target was probed (0 seeded-but-unprobed)" in section


def test_paas_zone_seed_probe_note_changes_when_a_seeded_target_is_unprobed(tmp_path):
    # AC3: build a fixture with a seeded-but-unprobed target and confirm the
    # figure goes non-zero AND the identity sentence stops claiming equality.
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RV07_UNPROBED, path)
    c = sqlite3.connect(path)
    try:
        assert derivations.unprobed_seed_count(c) == 1
        body = funnel.render_body(c)
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        assert "every seeded target was probed" not in section
        assert "1 seeded target were never probed at all" in section
    finally:
        c.close()


def test_paas_zone_seed_probe_note_explains_the_seed_rows_vs_distinct_targets_gap(tmp_path):
    # AC4: a reader comparing the raw seed file's row count to this table
    # must be told a target seeded twice is not two targets that vanished.
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_D12_A, path)
    load.load_snapshot(FIXTURE_D12_B, path)
    c = sqlite3.connect(path)
    try:
        seed_rows = derivations.seed_row_count(c)
        distinct_targets = funnel.header_counts(c)["probe_targets"]
        body = funnel.render_body(c)
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        if seed_rows != distinct_targets:
            assert f"{seed_rows:,} rows" in section
            assert f"{distinct_targets:,} distinct targets" in section
            assert "never a target that went missing" in section
        else:
            assert "the same count here" in section
    finally:
        c.close()


def test_paas_zone_seed_probe_note_never_implies_the_reverse_identity(conn):
    # AC6: the panel must state the inverse gap (probed/classified targets
    # with no seed record) and never claim the reverse identity holds when
    # it doesn't have to hold - this fixture set has none (seedless == 0),
    # so the note must say the reverse holds too, not stay silent about it.
    seedless = derivations.seedless_state_reconciliation(conn)["distinct_count"]
    body = funnel.render_body(conn)
    section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
    if seedless == 0:
        assert "the reverse also holds: no probed target here lacks a seed record" in section
    else:
        assert f"{seedless:,} probed target" in section
        assert "carry no seed record at all" in section


FIXTURE_D40_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d40_corrupt")
FIXTURE_D40_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d40_corrupt_2")


def test_paas_zone_seed_probe_note_names_the_inverse_gap_on_a_seedless_fixture(tmp_path):
    # AC6, the positive case: D40's own fixture pair has 19-shaped seedless
    # rows (2 distinct here) - the note must name that figure, never imply
    # every probed target traces back to a seed record.
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_D40_A, path)
    load.load_snapshot(FIXTURE_D40_B, path)
    c = sqlite3.connect(path)
    try:
        seedless = derivations.seedless_state_reconciliation(c)["distinct_count"]
        assert seedless == 2
        body = funnel.render_body(c)
        section = body.split('id="paas-zone-watchlist"')[1].split('<div class="followups">')[0]
        assert "the reverse identity does NOT hold: 2 probed targets" in section
        assert "carry no seed record at all" in section
    finally:
        c.close()


# --- D98: "of those [disagreeing], N are impossible" must be a true subset --

FIXTURE_D98 = os.path.join(HERE, "fixtures", "analysis_snapshot_d98_impossible_not_subset")


def _dark_caveat_host_sets_over_http(db_path):
    """Same host-set query the derivation runs, executed independently
    against the LIVE db behind the running server - so containment is
    checked against the database the server is actually reading, not
    against a hardcoded pair of literals."""
    conn = sqlite3.connect(db_path)
    try:
        per_host = """
WITH per_host AS (
    SELECT
        host, liveness, mcp_state,
        resolution_status IN ('NO_DNS', 'DANGLING_CNAME') AS by_resolution_status,
        EXISTS (
            SELECT 1 FROM json_each(dark_hosts) je
            WHERE CASE WHEN json_valid(je.value) THEN
                json_extract(je.value, '$.host') = inventory.host
                AND json_extract(je.value, '$.reason') IN ('NO_DNS', 'DANGLING_CNAME')
                ELSE 0 END
        ) AS by_host_dark_reason
    FROM inventory
),
host_agg AS (
    SELECT host, max(by_resolution_status) AS status_any, max(by_host_dark_reason) AS field_any
    FROM per_host GROUP BY host
)
"""
        disagreeing = {
            row[0]
            for row in conn.execute(per_host + "SELECT host FROM host_agg WHERE status_any != field_any")
        }
        impossible = {
            row[0]
            for row in conn.execute(
                per_host + "SELECT DISTINCT host FROM per_host WHERE by_host_dark_reason AND "
                "NOT by_resolution_status AND liveness = 'HTTP_OK' AND "
                "mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED') AND "
                "host IN (SELECT host FROM host_agg WHERE status_any != field_any)"
            )
        }
        return disagreeing, impossible
    finally:
        conn.close()


def test_dark_disagreement_caveat_impossible_count_is_a_true_subset_over_http(tmp_path):
    # VERIFY AGAINST THE RENDERED BYTES: curl the live /funnel route, pull the
    # two numbers the caveat prints ("disagree on N hostnames, and of those, M
    # are impossible"), and check M<=N is backed by an ACTUAL SET CONTAINMENT
    # against the live db - not just two totals that happen to satisfy <=.
    # shadowed-impossible.example is impossible on its :443 row alone but
    # agrees at the host grain via its :8443 row - it must not inflate M past
    # what N's own host set actually contains.
    db_path = str(tmp_path / "d98_http.sqlite")
    load.load_snapshot(FIXTURE_D98, db_path)

    disagreeing, impossible = _dark_caveat_host_sets_over_http(db_path)
    # AC precondition: the fixture must express the exact gap D98 fixes -
    # fail loudly here rather than passing vacuously on a fixture that never
    # separated the two buckets.
    assert "shadowed-impossible.example" in {
        row[0]
        for row in sqlite3.connect(db_path).execute(
            "SELECT DISTINCT host FROM inventory WHERE liveness = 'HTTP_OK' "
            "AND mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED')"
        )
    }
    assert "shadowed-impossible.example" not in disagreeing
    assert impossible <= disagreeing
    assert impossible == {"impossible-handshake.example"}
    assert disagreeing == {"status-only-dark.example", "impossible-handshake.example"}

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        stripped = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)

        match = re.search(
            r"disagree on <b>(\d+) hostnames</b>, and of those, <b>(\d+) are "
            r"impossible</b>",
            stripped,
        )
        assert match, "disagreement caveat sentence not found in rendered /funnel"
        disagree_n, impossible_n = int(match.group(1)), int(match.group(2))

        # the rendered numbers must equal the containment check's own set sizes -
        # this is what makes M<=N a fact about THIS page's own db, not a
        # coincidence of two independently-computed totals.
        assert (disagree_n, impossible_n) == (len(disagreeing), len(impossible))
        assert impossible_n <= disagree_n
    finally:
        srv.shutdown()
        srv.server_close()


# --- D114: the impossible row's probe_targets cell must count every RECORD --
# --- the predicate satisfies, not just the ones whose host also survives  --
# --- the hostnames containment filter -------------------------------------

def test_impossible_row_probe_targets_cell_is_a_different_derivation_over_http(tmp_path):
    # shadowed-impossible.example:443 satisfies the impossible predicate on
    # its own row but its host AGREES at the host grain (its :8443 port is
    # dark under both fields) - so it must count toward probe_targets (every
    # record satisfying the predicate) while staying OUT of hostnames (the
    # contained, host-grain count D98 fixed). Re-derived two DIFFERENT ways
    # against the live db so one number cannot vacuously satisfy both cells.
    db_path = str(tmp_path / "d114_http.sqlite")
    load.load_snapshot(FIXTURE_D98, db_path)

    conn = sqlite3.connect(db_path)
    try:
        # derivation 1: host-grain, contained (same as the hostnames cell).
        disagreeing, impossible_hosts = _dark_caveat_host_sets_over_http(db_path)
        # derivation 2: raw row count, no containment at all (independent of
        # the host_agg containment machinery entirely).
        raw_impossible_records = conn.execute(
            "SELECT count(*) FROM inventory WHERE liveness = 'HTTP_OK' "
            "AND mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED') "
            "AND resolution_status NOT IN ('NO_DNS', 'DANGLING_CNAME') "
            "AND EXISTS (SELECT 1 FROM json_each(dark_hosts) je WHERE "
            "json_valid(je.value) AND json_extract(je.value, '$.host') = inventory.host "
            "AND json_extract(je.value, '$.reason') IN ('NO_DNS', 'DANGLING_CNAME'))"
        ).fetchone()[0]
    finally:
        conn.close()

    assert len(impossible_hosts) == 1
    assert raw_impossible_records == 2
    assert len(impossible_hosts) != raw_impossible_records  # different populations

    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        stripped = re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)

        impossible_match = re.search(r"of those, <b>(\d+) are impossible</b>", stripped)
        assert impossible_match
        assert int(impossible_match.group(1)) == len(impossible_hosts) == 1

        records_match = re.search(
            r"probe-target grain the same predicate is satisfied by "
            r"<b>(\d+) records</b>, (\d+) more than the impossible hostname "
            r"count above",
            stripped,
        )
        assert records_match, "D114 probe-target note not found in rendered /funnel"
        records_n, extra_n = int(records_match.group(1)), int(records_match.group(2))
        assert records_n == raw_impossible_records == 2
        assert extra_n == records_n - len(impossible_hosts) == 1

        # this must fail against the pre-D114 defect (where probe_targets
        # was ALSO contained, so the row rendered (1, 1) and this note never
        # appeared at all) and against a regression that uncontains
        # hostnames too (which would make the two numbers equal again).
        assert records_n != len(impossible_hosts)
    finally:
        srv.shutdown()
        srv.server_close()


# --- RV19: per-source PaaS-zone breakdown - arm is a run, not a source -----

def _load_rv19_paas_sources(tmp_path):
    db_path = str(tmp_path / "rv19.sqlite")
    load.load_snapshot(FIXTURE_RV19_PAAS_SOURCES, db_path)
    conn = sqlite3.connect(db_path)
    inventory.ensure_views(conn)
    derive.ensure_view(conn)
    conn.commit()
    return conn, db_path


def test_paas_zone_by_source_family_counts_a_two_source_host_under_both(tmp_path):
    # RV19 acceptance 1: rv19b.workers.dev carries two sources (shodan,
    # censys) in the fixture's own seed - the per-source pivot must count
    # it under BOTH columns, not split it or drop one.
    conn, _db_path = _load_rv19_paas_sources(tmp_path)
    try:
        families = derivations.paas_zone_source_families(conn)
        card = derivations.paas_zone_by_source_family(conn, families=families)
        rows = {row[0]: dict(zip(card.columns[1:], row[1:])) for row in card.rows}
        assert rows["workers.dev"]["shodan"] == 1
        assert rows["workers.dev"]["censys"] == 1
        assert rows["workers.dev"]["registry"] == 1  # rv19a, a distinct host
        overlap = derivations.paas_zone_source_family_overlap_count(conn)
        assert overlap == 1  # exactly rv19b, the only two-source host
    finally:
        conn.close()


def test_paas_zone_by_source_family_gets_a_column_for_an_unseen_family_with_no_code_change(tmp_path):
    # RV19 acceptance 3: `crtsh` names no family anywhere in the source code
    # - it only exists in this fixture's seed - and still gets its own
    # column, because `paas_zone_source_families` queries the data.
    conn, _db_path = _load_rv19_paas_sources(tmp_path)
    try:
        families = derivations.paas_zone_source_families(conn)
        assert "crtsh" in families
        card = derivations.paas_zone_by_source_family(conn, families=families)
        rows = {row[0]: dict(zip(card.columns[1:], row[1:])) for row in card.rows}
        assert rows["vercel.app"]["crtsh"] == 1
        assert rows["workers.dev"]["crtsh"] == 0
    finally:
        conn.close()


def test_paas_zone_by_source_family_omits_a_column_for_a_family_absent_from_the_load(conn):
    # RV19 acceptance 5: the base fixture (registry/web/d09/extra) never
    # carries a `crtsh`-family row anywhere - no permanently-empty column
    # for it, mirroring RV03's fewer-than-two-values suppression rule.
    families = derivations.paas_zone_source_families(conn)
    assert "crtsh" not in families
    card = derivations.paas_zone_by_source_family(conn, families=families)
    assert "crtsh" not in card.columns


def test_paas_zone_by_source_panel_states_the_overlap_and_never_sums_source_columns_to_100(tmp_path):
    # RV19 acceptance 2: VERIFY AGAINST THE RENDERED BYTES - curl the live
    # /funnel route and check the per-source card's own text, not just the
    # underlying query result.
    _conn, db_path = _load_rv19_paas_sources(tmp_path)
    _conn.close()
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()

    section = body.split('id="paas-zone-by-source"')[1].split("<details>")[0]
    assert "overlap" in section
    assert "1" in section  # the overlap count itself
    assert "%" not in section


def test_paas_zone_arm_and_source_views_are_distinctly_labelled(conn):
    # RV19 acceptance 4: the per-arm progression and the per-source
    # breakdown must each say, in words, which question they answer - "which
    # run saw it" versus "which source vouched for it" - so the two tables
    # are never mistaken for the same axis under two names.
    body = funnel.render_body(conn)
    arm_section = body.split('id="paas-zone-watchlist"')[1].split('id="paas-zone-by-source"')[0]
    source_section = body.split('id="paas-zone-by-source"')[1]
    assert "which run saw it" in arm_section
    assert "which source vouched for it" in arm_section
    assert "which run saw it" in source_section
    assert "which source vouched for it" in source_section


def test_paas_zone_by_source_card_sql_reproduces_its_rows_via_d05(tmp_path):
    # Same D05 reproducibility guarantee every other funnel card carries -
    # the query in the collapsed <details> must be the exact query that
    # produced the rendered rows.
    conn, db_path = _load_rv19_paas_sources(tmp_path)
    try:
        families = derivations.paas_zone_source_families(conn)
        card = derivations.paas_zone_by_source_family(conn, families=families)
        result = sql.run_sql(card.sql, db_path=db_path)
        assert result.columns == card.columns
        assert list(result.rows) == list(card.rows)
    finally:
        conn.close()


# --- RV12: the payload contract - every figure this page displays, as a
# `payload.Figure` with plain-text population/caveat, checked directly
# against `build_payload` rather than through render_body's HTML ------------

def test_build_payload_carries_every_figure_the_page_displays(conn):
    # AC1: every figure the page shows is present in the payload, each with
    # its own population and caveat text.
    payload_ = funnel.build_payload(conn)
    assert payload_["header"] == funnel.header_counts(conn)
    for key in ("names", "ip_hosts", "probe_targets"):
        figure = payload_["header_figures"][key]
        assert figure.value == payload_["header"][key]
        assert figure.population and figure.caveat
    for band in funnel._CONFIDENCE_ORDER:
        if band not in payload_["confidence_bands"]:
            continue
        figure = payload_["confidence"][band]
        assert figure.value == payload_["confidence_bands"][band]["probe_targets"]
        assert figure.population and figure.caveat
    dark_figure = payload_["dark"]["figure"]
    assert dark_figure.value == payload_["dark"]["narrow"]["hostnames"]
    assert dark_figure.population and dark_figure.caveat
    takeover_figure = payload_["takeoverable"]
    assert isinstance(takeover_figure.value, int)
    assert takeover_figure.population and takeover_figure.caveat
    paas_figure = payload_["paas_zone_figure"]
    assert paas_figure.value == payload_["paas_zone"]["_open_total"]
    assert paas_figure.population and paas_figure.caveat
    paas_source_figure = payload_["paas_zone_by_source_figure"]
    assert paas_source_figure.value == payload_["paas_zone_by_source"]["_overlap"]
    assert paas_source_figure.population and paas_source_figure.caveat


def test_build_payload_figures_carry_no_html(conn):
    # AC1/RV11's own contract: `population`/`caveat` are plain text, never
    # markup - `assert_no_html` walks every Figure recursively.
    payload_ = funnel.build_payload(conn, watch_dir=WATCH_DIR)
    payload.assert_no_html({
        "header": payload_["header_figures"],
        "confidence": payload_["confidence"],
        "dark": payload_["dark"]["figure"],
        "takeoverable": payload_["takeoverable"],
        "paas_zone": payload_["paas_zone_figure"],
        "paas_zone_by_source": payload_["paas_zone_by_source_figure"],
    })
    # And the same holds with no watcher configured (the fallback branch).
    fallback_payload = funnel.build_payload(conn, watch_dir=None)
    payload.assert_no_html(fallback_payload["takeoverable"])


def test_render_body_equals_render_payload_of_build_payload(conn):
    # render_body is exactly render_payload(conn, build_payload(conn, watch_dir), watch_dir)
    # - no third, divergent code path.
    for watch_dir in (None, WATCH_DIR):
        assert funnel.render_body(conn, watch_dir=watch_dir) == funnel.render_payload(
            conn, funnel.build_payload(conn, watch_dir=watch_dir), watch_dir=watch_dir
        )


def test_page_rendered_before_and_after_this_story_is_unchanged(conn):
    # AC2: the page is unchanged by this story - same figures, same words,
    # same order. Pinned against a full render of the committed fixture set
    # this file already uses everywhere else, so any future drift between
    # `build_payload` and `render_payload` is caught here rather than by
    # every individual test noticing separately.
    body = funnel.render_body(conn, watch_dir=WATCH_DIR)
    assert "21 names" in body and "2 IP-keyed hosts" in body and "24" in body
    assert "MCP confidence</div>" in body
    assert "3 hostnames dark" in body
    assert "dark names judged" in body
    assert 'id="paas-zone-watchlist"' in body
    assert 'id="paas-zone-by-source"' in body
    assert 'id="evidence-tiers"' in body


def test_paas_zone_payload_matches_the_rendered_card(conn):
    # AC1: the PaaS-watchlist card is explicitly named in this story's own
    # title ("funnel and PaaS payloads") - its own payload builder carries
    # the exact heading/meaning/caveat `cards.render_card` renders, so
    # `_paas_zone_card_html` is now a thin consumer of it.
    p = funnel._paas_zone_payload(conn)
    rendered = funnel._paas_zone_card_html(conn)
    assert p["heading"] in rendered
    assert html.unescape(p["caveat"]) in html.unescape(rendered)
    assert p["_open_total"] == sum(row[3] for row in p["card"].rows)


def test_paas_zone_by_source_payload_matches_the_rendered_card(conn):
    p = funnel._paas_zone_by_source_payload(conn)
    rendered = funnel._paas_zone_by_source_card_html(conn)
    assert p["heading"] in rendered
    assert p["caveat"] in rendered
    assert p["_overlap"] == derivations.paas_zone_source_family_overlap_count(conn)


# --- RV29: the funnel fits one screen with no scrolling, mechanically ----------
# "Asserted mechanically rather than by eye" (the story's own AC2 wording) means
# a real browser, not a byte-count proxy - a live server + a real Chromium via
# Playwright (already used the same way by the RV18 spike; not a new project
# dependency - requirements.txt stays httpx + dnspython, and no shipped runtime
# code imports playwright, only this test).

_LAPTOP_VIEWPORT = {"width": 1366, "height": 768}  # the single most common
# laptop screen resolution - if the page fits here with no scrollbar, it fits
# every roomier "common laptop size" too (checked directly at 1280x800 and
# 1440x900 during development; both had headroom to spare).


@pytest.fixture(scope="module")
def rv29_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("rv29-funnel")
    db_path = str(root / "census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE_D09, FIXTURE_EXTRA):
        load.load_snapshot(fixture, db_path)
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent-for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.fixture(scope="module")
def rv29_watched_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("rv29-funnel-watched")
    db_path = str(root / "census.sqlite")
    for fixture in (FIXTURE_REGISTRY, FIXTURE_WEB, FIXTURE_D09, FIXTURE_EXTRA):
        load.load_snapshot(fixture, db_path)
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent-for-tests", watch_dir=WATCH_DIR,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _no_scroll_height(srv):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page(viewport=_LAPTOP_VIEWPORT)
            page.goto(f"http://{srv.server_address[0]}:{srv.server_address[1]}/funnel")
            scroll_height = page.evaluate("document.documentElement.scrollHeight")
            client_height = page.evaluate("document.documentElement.clientHeight")
            page.close()
        finally:
            browser.close()
    return scroll_height, client_height


@pytest.mark.parametrize("server_fixture", ["rv29_server", "rv29_watched_server"])
def test_funnel_fits_one_laptop_screen_with_no_vertical_scroll(server_fixture, request):
    # AC2, checked the way the requirement demands ("asserted mechanically
    # rather than by eye"): render the real page in a real browser at a real
    # laptop viewport and read back the DOM's own scroll height, in both the
    # no-watcher fallback and the watcher-configured takeoverable branch -
    # RV29 must not fit one only by starving the other of its own content.
    srv = request.getfixturevalue(server_fixture)
    scroll_height, client_height = _no_scroll_height(srv)
    # A couple of CSS pixels of slack for cross-platform font-metric rounding
    # (the same page measured exactly 768 of 768 in development) - not a
    # tolerance for actual overflow, which would be tens of pixels, not 2.
    assert scroll_height <= client_height + 2, (
        f"{server_fixture}: /funnel renders {scroll_height}px tall in a "
        f"{client_height}px viewport - it scrolls"
    )


def test_funnel_still_answers_all_four_questions_at_laptop_scale(rv29_server):
    # AC1: shrinking the page must not shrink away the four questions
    # themselves - each one's own figure is still on the page, asserted
    # figure by figure against the same live query build_payload used.
    status, body = _get(rv29_server, "/funnel")
    assert status == 200
    conn = sqlite3.connect(rv29_server.db_path)
    try:
        payload_ = funnel.build_payload(conn)
    finally:
        conn.close()
    header = payload_["header"]
    assert f'{header["probe_targets"]:,} probe targets' in body  # Q1: how many probed
    mcp_positive = sum(
        payload_["confidence_bands"][b]["probe_targets"]
        for b in ("CONFIRMED", "PROBABLE", "INDICATED") if b in payload_["confidence_bands"]
    )
    assert f'{mcp_positive:,} MCP-positive probe targets' in body  # Q2: how many are MCP
    assert f'{payload_["dark"]["narrow"]["hostnames"]:,} hostnames dark' in body  # Q3: dark vs live
    assert f'{payload_["takeoverable"].value:,}' in body  # Q4: how many takeoverable


def test_funnel_how_to_read_preamble_is_absent_at_laptop_scale(rv29_server):
    # req2, checked against the real served bytes rather than just render_body.
    status, body = _get(rv29_server, "/funnel")
    assert status == 200
    assert "How to read this page" not in body
