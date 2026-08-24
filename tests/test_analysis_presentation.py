"""D36: cross-cutting presentation fixes - the numbers are hard to read and
the enums render raw. Each acceptance criterion is pinned against rendered
HTTP bytes (never a function's return value alone), per the story's own
"VERIFY AGAINST THE RENDERED BYTES" requirement:

1. Every count on every route carries a thousands separator - scanned as a
   bare 5+ digit run outside <style>/<pre>/<code> (hex colours, SQL text and
   short commit hashes are not counts).
2. Every enum's first rendered occurrence carries a gloss.
3. Every funnel stage renders a composition strip.
4. The banner states the denominator consequence for BOTH the not-loaded and
   excluded branches, renders a checksum mismatch distinctly, and its
   wording matches what the loader actually verified.
5. A non-zone value in the zone box says so rather than returning a silent
   zero.

stdlib only: html.client + json + os + re + threading + string (host-label
generation) - no live network, no `claude` spawn.
"""
import html
import http.client
import json
import os
import re
import string
import threading

import pytest

from analysis import load, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

# Large enough to force a 5-digit count through every screen's header/total,
# small enough to build and load in well under a second.
_SCALE_N = 12345


def _label(i):
    """0 -> 'a', 25 -> 'z', 26 -> 'ba', ... - letters only, so a synthetic
    hostname never itself contains a digit run that could be mistaken for
    one of the counts this test is scanning for."""
    letters = string.ascii_lowercase
    out = ""
    n = i
    while True:
        out = letters[n % 26] + out
        n //= 26
        if n == 0:
            break
        n -= 1
    return out


def _write_scale_snapshot(root, snapshot_id, n=_SCALE_N):
    """A synthetic snapshot with `n` distinct hosts, spread across every
    mcp_state this project's own taxonomy recognises, so the funnel's
    mcp_confidence/access bands and the targets/runs totals all carry a
    5-digit count. No SHA256SUMS (not this test's concern) and zero dark
    rows (no verdicts needed) - kept minimal, since criterion 1 only needs
    scale, not every other screen's full behaviour."""
    snap_dir = os.path.join(root, snapshot_id)
    os.makedirs(snap_dir, exist_ok=True)

    states = ("MCP_OPEN", "MCP_AUTH_PROTECTED", "MCP_OPEN_UNCONFIRMED", "MCP_PRESENT_UNREACHED", "NOT_MCP_UNVERIFIED")
    seed_rows, state_rows, capture_lines = [], [], []
    for i in range(n):
        host = f"h{_label(i)}.example"
        target_id = f"{host}:443"
        mcp_state = states[i % len(states)]
        resolution_status = "ALIVE_MCP" if mcp_state != "NOT_MCP_UNVERIFIED" else "ALIVE_NOT_MCP"
        seed_rows.append({
            "target_id": target_id, "authority": host, "port": 443, "kind": "name",
            "connect_ips": ["203.0.113.1"], "paths": [], "aliases": [],
            "sources": [{"source": "shodan", "observed_at": "2026-07-15T00:00:00Z"}],
            "meta": {}, "ssl": None,
        })
        state_rows.append({
            "target_id": target_id, "host": host, "port": 443,
            "resolution_status": resolution_status, "evidence": {}, "dark_hosts": [],
            "liveness": "HTTP_OK", "mcp_state": mcp_state, "framework": None, "cors_scope": None,
            "oauth_resource_metadata": None, "oauth_implied_host": None, "oauth_implied_path": None,
            "modern_supported_versions": None, "protocol_version": "2025-11-25",
            "protocol_version_source": "initialize_reply", "protocol_version_offered": "2025-11-25",
        })
        capture_lines.append(json.dumps({
            "target_id": target_id, "ip": "203.0.113.1", "port": 443, "host": host,
            "path": "/mcp", "final_host": host, "final_path": "/mcp", "method": "MODERN",
            "layer_reached": "http", "http_status": 200, "tier": "high", "error": None,
            "cert_valid": True, "observed_at": "2026-08-01T00:00:00+00:00",
            "dns": {"status": "A", "a": [], "aaaa": [], "cname_chain": []},
            "body_snippet": "", "headers": {},
        }))

    with open(os.path.join(snap_dir, "MANIFEST.json"), "w") as f:
        json.dump({
            # All-letter hash - a short-commit render must never itself be
            # mistaken for one of the counts this test scans for.
            "code_commit": "deadbeef" + "0" * 32,
            "seed": {"sources": ["shodan"], "source_counts": {"shodan": n}, "targets": n},
            "snapshot": snapshot_id, "stages_run": [1, 2, 3, 4], "taken_at": "2026-08-01",
            "why": "D36 presentation scale fixture - synthetic, letters-only hostnames.",
        }, f)
    with open(os.path.join(snap_dir, "01_seed.json"), "w") as f:
        json.dump(seed_rows, f)
    with open(os.path.join(snap_dir, "03_state.json"), "w") as f:
        json.dump(state_rows, f)
    with open(os.path.join(snap_dir, "04_verdicts.json"), "w") as f:
        json.dump([], f)
    with open(os.path.join(snap_dir, "02_captures.jsonl"), "w") as f:
        f.write("\n".join(capture_lines) + "\n")
    return snap_dir


@pytest.fixture(scope="module")
def scale_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("d36-scale")
    snap_dir = _write_scale_snapshot(str(root), "2026-08-20-d36-scale")
    db_path = str(root / "census.sqlite")
    load.load_snapshot(snap_dir, db_path)
    load.load_snapshot(FIXTURE_DIR, db_path)  # a second, small run - composition/overlap too
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent-for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


# --- criterion 1: thousands separators, scanned as an absence of bare runs ---

_STRIP_BLOCK_RE = re.compile(r"<style>.*?</style>|<pre>.*?</pre>|<code>.*?</code>", re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_BARE_DIGIT_RUN_RE = re.compile(r"(?<!\d)\d{5,}(?!\d)")


def _assert_no_bare_five_digit_run(body, route):
    # Query-carrying attributes (a followup link's href, a hidden input's
    # value) legitimately hold un-grouped digits - a URL is not a rendered
    # count. Drop every tag (attributes included) after dropping <style>/
    # <pre>/<code>, leaving only the inter-tag visible text this criterion
    # is actually about.
    visible = html.unescape(_TAG_RE.sub(" ", _STRIP_BLOCK_RE.sub(" ", body)))
    m = _BARE_DIGIT_RUN_RE.search(visible)
    assert m is None, (
        f"{route}: a bare 5+ digit run rendered with no thousands separator: "
        f"...{visible[max(m.start() - 40, 0):m.end() + 10]!r}..." if m else ""
    )


@pytest.mark.parametrize("route", [
    "/funnel", "/targets", "/runs",
    # Pinned to the scale snapshot explicitly - the default (latest_snapshot,
    # picked alphabetically) lands on the small shared fixture instead, whose
    # placeholder all-zero commit hash ("0000000000...0") is itself a run of
    # digits with no separator - a fixture artefact, not a count, and not
    # what this criterion is about.
    "/drill?snapshot=2026-08-20-d36-scale",
])
def test_no_bare_five_digit_run_on_any_route_at_scale(scale_server, route):
    status, body = _get(scale_server, route)
    assert status == 200
    _assert_no_bare_five_digit_run(body, route)


def test_the_scale_fixture_actually_forces_a_comma_grouped_five_digit_count(scale_server):
    # Proves the test above is not vacuous - the union's total probe-target
    # count really is 5 digits and really does appear, comma-grouped.
    status, body = _get(scale_server, "/funnel")
    assert status == 200
    assert f"{_SCALE_N + 12:,}" in body or f"{_SCALE_N:,}" in body


# --- criterion 2: enum values get a human gloss on first use --------------

def test_targets_table_glosses_mcp_confidence_on_first_occurrence_only(scale_server):
    status, body = _get(scale_server, "/targets?mcp_confidence=CONFIRMED&page_size=200")
    assert status == 200
    # D42: CONFIRMED now renders as a severity pill (plain/green variant,
    # so no ".g"/".r"/".m" suffix) rather than bare <code> - every CONFIRMED
    # cell carries the pill; only the first carries the '— <meaning>' gloss
    # span (cards.first_use_pill, one seen-set per axis per render).
    assert body.count('<span class="pill">CONFIRMED</span>') >= 2
    assert body.count('<span class="gloss">— protocol-level proof') == 1


def test_targets_port_expand_glosses_a_raw_mcp_state_on_first_use(scale_server):
    # h + _label(0) == "ha" is the one host seeded with mcp_state=MCP_OPEN.
    status, body = _get(scale_server, "/targets?host=ha.example&expand=ha.example")
    assert status == 200
    assert "MCP_OPEN" in body
    assert "handshake completed" in body  # derive.STATE_GLOSS["MCP_OPEN"]


def test_drilldown_state_table_glosses_mcp_state(scale_server):
    status, body = _get(scale_server, "/drill?snapshot=2026-08-20-d36-scale")
    assert status == 200
    assert any(gloss in body for gloss in (
        "handshake completed", "confirmed MCP, behind auth", "answered, no MCP evidence",
    ))


# --- criterion 3 (D53-amended): exactly one composition strip, on the seed
# rung, not one per funnel stage --------------------------------------------

def test_only_the_seed_rung_carries_a_composition_strip(scale_server):
    # D53: the mockup has exactly one `<div class="strip">`, on "Seeded &
    # probed" - repeating it under every rung's own, differently-scoped
    # number visually decomposed a total the rung does not partition. This
    # replaces the old "one strip per stage" assertion, which pinned that
    # defect as if it were the requirement.
    status, body = _get(scale_server, "/funnel")
    assert status == 200
    stage_count = body.count('<div class="stage">')
    strip_count = body.count('<div class="strip">')
    assert stage_count >= 3  # seed, confidence, dark, (+ takeoverable when watch_dir configured)
    assert strip_count == 1, (
        f"{stage_count} funnel stages but {strip_count} carry a composition strip - expected 1"
    )
    # The one strip sits inside the FIRST stage block (Seeded & probed).
    first_stage_start = body.index('<div class="stage">')
    second_stage_start = body.index('<div class="stage">', first_stage_start + 1)
    assert '<div class="strip">' in body[first_stage_start:second_stage_start]
    assert '<div class="strip">' not in body[second_stage_start:]
    # Every other rung carries a one-line cross-reference instead.
    xref_count = body.count("Per-run composition: see the")
    assert xref_count == stage_count - 1, (
        f"{stage_count} funnel stages but {xref_count} carry the composition cross-reference "
        f"- expected {stage_count - 1} (every rung except the seed rung)"
    )


# --- criterion 4: the banner ------------------------------------------------

def test_banner_excluded_branch_carries_the_denominator_consequence_sentence(tmp_path):
    import shutil
    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(
        os.path.join(HERE, "fixtures", "analysis_snapshot_no_redirect"),
        root / "analysis_snapshot_no_redirect",
    )
    db_path = str(tmp_path / "census.sqlite")
    load.load_all(db_path=db_path, snapshots_root=str(root))

    data = server.banner_data(db_path, snapshots_root=str(root))
    banner = server.render_banner(data)
    # D36's bug: when EVERY missing snapshot is excluded (none merely
    # "not loaded"), the consequence sentence lived only in the empty
    # not_loaded branch and never rendered at all.
    assert data["not_loaded"] == []
    assert data["excluded"]
    assert "so every denominator here means 1 of 2" in banner
    assert "Excluded" in banner


def test_banner_renders_a_status_set_with_mismatch_as_its_own_bucket(tmp_path):
    import sqlite3
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    conn = sqlite3.connect(db_path)
    try:
        # Defensive case: a provenance row recorded a mismatch (whatever the
        # historical cause) - before D36 this status set matched neither
        # `verified` (not exactly {"verified"}) nor `not_verifiable`, so the
        # snapshot silently dropped out of the checksum line entirely.
        conn.execute("UPDATE provenance SET status='mismatch' WHERE kind='checksum' AND key='03_state.json'")
        conn.commit()
    finally:
        conn.close()

    data = server.banner_data(db_path, snapshots_root="/nonexistent-for-tests")
    assert data["mismatch"] == ["analysis_snapshot"]
    assert "analysis_snapshot" not in data["verified"]
    assert "analysis_snapshot" not in data["not_verifiable"]
    banner = server.render_banner(data)
    assert "Checksum mismatch" in banner
    assert "analysis_snapshot" in banner.split("Checksum mismatch")[1]


def test_banner_names_the_single_not_verifiable_snapshot_with_correct_grammar(tmp_path):
    import shutil
    unsummed = tmp_path / "no_sums"
    shutil.copytree(FIXTURE_DIR, unsummed)
    os.remove(unsummed / "SHA256SUMS")
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(str(unsummed), db_path)

    data = server.banner_data(db_path, snapshots_root="/nonexistent-for-tests")
    banner = server.render_banner(data)
    assert "carries no sums file" in banner
    assert "carry no sums file" not in banner


def test_banner_names_partial_checksum_coverage_when_the_manifest_lists_more_than_the_core_files(tmp_path):
    import shutil
    snap_dir = tmp_path / "snapshots" / "analysis_snapshot"
    snap_dir.parent.mkdir()
    shutil.copytree(FIXTURE_DIR, snap_dir)
    with open(snap_dir / "SHA256SUMS", "a") as f:
        f.write("deadbeef" + "0" * 56 + "  EXTRA_FILE_A.json\n")
        f.write("cafebabe" + "0" * 56 + "  EXTRA_FILE_B.json\n")
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(str(snap_dir), db_path)

    data = server.banner_data(db_path, snapshots_root=str(tmp_path / "snapshots"))
    assert data["partial_checksum_coverage"] == {"analysis_snapshot": (len(load._CORE_STAGE_FILES), 7)}
    banner = server.render_banner(data)
    assert "5 of 7" in banner
    assert "not every line it lists" in banner


# --- criterion 5: the zone box --------------------------------------------

def test_an_unknown_zone_value_says_so_instead_of_returning_a_silent_zero(scale_server):
    status, body = _get(scale_server, "/targets?paas_zone=Workers.dev")
    assert status == 200
    assert "isn&#x27;t a known PaaS zone" in body or "isn't a known PaaS zone" in body
    # And the rejected value must not survive into the pager/toggle links -
    # a reader paging forward must not silently re-apply the same typo.
    assert "paas_zone=Workers.dev" not in body


def test_a_known_zone_value_filters_normally_with_no_spurious_note(scale_server):
    status, body = _get(scale_server, "/targets?paas_zone=workers.dev")
    assert status == 200
    assert "isn&#x27;t a known PaaS zone" not in body and "isn't a known PaaS zone" not in body


def test_zone_control_is_a_select_over_the_full_paas_watchlist(scale_server):
    from analysis import classify
    status, body = _get(scale_server, "/targets")
    assert status == 200
    m = re.search(r'name="paas_zone">(.*?)</select>', body, re.S)
    assert m is not None
    options = set(re.findall(r'<option value="([^"]*)"', m.group(1)))
    assert options == {""} | classify.PAAS_ZONES


# --- tablist semantics (requirement: aria-selected is not valid on a bare link) --

# --- requirement: short labels on the matrix axes ---------------------------

@pytest.mark.parametrize("snapshot,expected", [
    # The four real arm-naming patterns DASHBOARD.md's four loaded snapshots
    # actually use - a 31-char id on a matrix axis is exactly what D36 flags.
    ("2026-08-13-shodan-censys-18085", "08-13 host"),
    ("2026-08-16-censys-web-27228", "08-16 web"),
    ("2026-08-17-web-delta-12740", "08-17 delta"),
    ("2026-08-17-registry-9764", "08-17 registry"),
])
def test_short_run_label_matches_the_mockups_compact_form(snapshot, expected):
    assert load.short_run_label(snapshot) == expected


def test_runs_overlap_matrix_uses_short_labels_not_the_full_snapshot_id(scale_server):
    status, body = _get(scale_server, "/runs")
    assert status == 200
    # The full id legitimately appears in the page's own banner (which snapshots
    # are loaded) - scoped here to just the matrix table itself.
    matrix = re.search(r'<table class="mx">.*?</table>', body, re.S)
    assert matrix is not None
    assert "08-20 host" in matrix.group(0)  # short_run_label("2026-08-20-d36-scale")
    # D46: every matrix cell/label now links to that run's own drilldown
    # (/drill?snapshot=<full id>), so the full id legitimately appears inside
    # an href attribute - scoped to the VISIBLE text (tags stripped), the
    # same convention cards.py's own topic-code guard uses, so this stays a
    # check on what a reader sees, not on the markup that makes it clickable.
    visible = re.sub(r"<[^>]+>", " ", matrix.group(0))
    assert "2026-08-20-d36-scale" not in visible


def test_nav_links_carry_role_tab_alongside_aria_selected(scale_server):
    status, body = _get(scale_server, "/funnel")
    assert status == 200
    assert re.search(r'<nav role="tablist">', body)
    tabs = re.findall(r"<a [^>]*role=\"tab\"[^>]*>", body)
    assert len(tabs) == 6  # R12: funnel/targets/runs/drill/review; RV25 adds claimable
    assert all('aria-selected="true"' in t or 'aria-selected="false"' in t for t in tabs)
