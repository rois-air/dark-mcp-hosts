"""RV26: the claimable page's per-row evidence trail (five pipeline stages,
in order, plus a cross-run history table) and its server-side `run_id`
filter.

Fixture rows/hostnames below are SYNTHETIC, written fresh for this story
(never copied out of runs/ or snapshots/) - every hostname ends in
`.example`, RFC 2606 reserved, matching test_claimable.py's own convention.
"""
import html
import json
import os
import re

from analysis import claimable, review

# --- fixture builders -------------------------------------------------------


def _verdict(**kw):
    base = {"takeoverable": False, "method": "NONE", "platform": None,
            "confidence": "low", "review": False}
    base.update(kw)
    return base


def _row(target_id, host, resolution_status, rdap_status, checked_at, verdict):
    return {
        "target_id": target_id, "host": host,
        "resolution_status": resolution_status, "rdap_status": rdap_status,
        "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": checked_at, "verdict": verdict,
    }


def _write_run(runs_root, run_id, rows, platforms_db=None, seed_rows=None,
                capture_rows=None, state_rows=None):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    if platforms_db is not None:
        with open(os.path.join(run_dir, "platforms.json"), "w") as f:
            json.dump(platforms_db, f)
    if seed_rows is not None:
        with open(os.path.join(run_dir, "01_seed.json"), "w") as f:
            json.dump(seed_rows, f)
    if capture_rows is not None:
        with open(os.path.join(run_dir, "02_captures.jsonl"), "w") as f:
            for c in capture_rows:
                f.write(json.dumps(c) + "\n")
    if state_rows is not None:
        with open(os.path.join(run_dir, "03_state.json"), "w") as f:
            json.dump(state_rows, f)
    return run_dir


def _strip_style(body):
    return re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)


ONE_HOST = "onehost.example"
MOVED_HOST = "movedhost.example"
RUN_A = "2026-08-20-run-a"
RUN_B = "2026-08-24-run-b"


def _build_fixture(runs_root):
    """3 verdict rows over 2 runs: `onehost.example` seen only in RUN_A (with
    a full seed/capture/state trail, for AC1), `movedhost.example` seen in
    both runs with a verdict that genuinely moves (NO_DNS/buy-domain in
    RUN_A -> RESOLVES/occupied in RUN_B, for AC2/AC3)."""
    _write_run(
        runs_root, RUN_A,
        rows=[
            _row(f"{ONE_HOST}:443", ONE_HOST, "RESOLVES", "NOT_APPLICABLE",
                 "2026-08-20T00:00:00Z",
                 _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                          confidence="low", reason="resolving_mechanism_unconfirmed")),
            _row(f"{MOVED_HOST}:443", MOVED_HOST, "NO_DNS", "RDAP_UNREGISTERED",
                 "2026-08-20T00:00:00Z",
                 _verdict(takeoverable=True, method="RDAP_UNREGISTERED",
                          confidence="high", reason="rdap_unregistered_domain")),
        ],
        platforms_db=[{"platform": "ExampleHost", "claim_tenant_slot": None,
                        "claim_custom_domain": None, "tenant_slot_exception_pattern": None}],
        seed_rows=[
            {"target_id": f"{ONE_HOST}:443", "sources": ["censys", "shodan"]},
            {"target_id": f"{MOVED_HOST}:443", "sources": ["registry"]},
        ],
        capture_rows=[
            {"target_id": f"{ONE_HOST}:443", "host": ONE_HOST, "path": "/",
             "method": "GET", "http_status": 200, "layer_reached": "http",
             "dns": {"status": "NOERROR"}, "observed_at": "2026-08-19T00:00:00Z"},
        ],
        state_rows=[
            {"target_id": f"{ONE_HOST}:443", "host": ONE_HOST,
             "resolution_status": "ALIVE_NOT_MCP", "liveness": "HTTP_OK",
             "mcp_state": "NOT_MCP_UNVERIFIED"},
        ],
    )
    _write_run(
        runs_root, RUN_B,
        rows=[
            _row(f"{MOVED_HOST}:443", MOVED_HOST, "RESOLVES", "NOT_APPLICABLE",
                 "2026-08-24T00:00:00Z",
                 _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                          confidence="high", reason="resolving_name_occupied")),
        ],
        platforms_db=[{"platform": "ExampleHost", "claim_tenant_slot": None,
                        "claim_custom_domain": None, "tenant_slot_exception_pattern": None}],
        seed_rows=[{"target_id": f"{MOVED_HOST}:443", "sources": ["registry"]}],
    )


# --- AC1: five stages, sourced from the recorded row, field by field ------


def test_row_expands_to_five_stages_sourced_from_the_recorded_row(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)
    body = _strip_style(claimable.render_body(runs_root))

    # Pipeline order, every stage present.
    assert "1. Seed" in body
    assert "2. Probe" in body
    assert "3. Classify" in body
    assert "4. Takeover judgement" in body
    assert "5. Cross-run history" in body

    # Stage 1: straight off onehost's own 01_seed.json row.
    assert "2 source(s): censys, shodan" in body

    # Stage 2: the honest active-footprint sentence, plus the single
    # selected capture's own recorded fields.
    assert "One handshake attempt against the published endpoint" in body
    assert "never <code>tools/list</code>, never <code>tools/call</code>" in body
    assert "NOERROR" in body
    assert "<code>GET /</code>" in body
    assert "<td>200</td>" in body
    assert "<td>http</td>" in body

    # Stage 3: straight off onehost's own 03_state.json row.
    assert "ALIVE_NOT_MCP" in body
    assert "NOT_MCP_UNVERIFIED" in body

    # Stage 4: the takeover judgement's own method/reason/platform.
    assert "PROVIDER_FINGERPRINT" in body
    assert "resolving_mechanism_unconfirmed" in body
    assert "ExampleHost" in body


# --- AC2: cross-run table - one line per run, in run order, matching a ----
# direct query.


def test_cross_run_history_has_one_entry_per_run_in_order_matching_a_direct_query(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)

    rows = review.load_verdict_rows(runs_root)
    direct_count = sum(1 for r in rows if r.get("host") == MOVED_HOST)
    assert direct_count == 2

    classified_all = claimable.classify_all(rows)
    history = claimable._history_by_host(classified_all)
    entries = history[MOVED_HOST]
    assert len(entries) == direct_count
    assert [e["run_id"] for e in entries] == [RUN_A, RUN_B]

    table_html = claimable._cross_run_table_html(entries)
    assert table_html.count("<tr><td>") == 2  # header row uses <tr><th>, not counted
    assert RUN_A in table_html and RUN_B in table_html


# --- AC3: a moved verdict is surfaced on the collapsed row, not just ------
# inside the expanded cross-run table.


def test_verdict_moved_is_flagged_and_surfaced_on_the_collapsed_row(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)

    rows = review.load_verdict_rows(runs_root)
    classified_all = claimable.classify_all(rows)
    history = claimable._history_by_host(classified_all)

    assert claimable.history_moved(history[MOVED_HOST]) is True
    assert claimable.history_moved(history[ONE_HOST]) is False  # single run: nothing to compare

    body = _strip_style(claimable.render_body(runs_root))
    # movedhost owns exactly 2 verdict rows (one per run) and both must carry
    # the pill - a reviewer must not have to expand every row to find it.
    assert body.count("verdict moved across runs") == 2


# --- AC4: a single-run host states that plainly, never a 1-row table ------


def test_single_run_host_states_no_history_to_compare(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)

    rows = review.load_verdict_rows(runs_root)
    classified_all = claimable.classify_all(rows)
    history = claimable._history_by_host(classified_all)
    entries = history[ONE_HOST]
    assert len(entries) == 1

    table_html = claimable._cross_run_table_html(entries)
    assert "Seen in exactly one run" in table_html
    assert "no cross-run history to compare" in table_html
    assert "<table>" not in table_html


# --- AC5: server-side run_id filter, reproducible from the URL, drops and -
# reports an unrecognised value.


def test_run_id_filter_narrows_the_page_and_is_reproducible_from_the_url(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)

    body_a = _strip_style(claimable.render_body(runs_root, f"run_id={RUN_A}"))
    assert "<b>2</b> judged" in body_a  # onehost + movedhost's RUN_A row only
    assert f'value="{RUN_A}" selected' in body_a
    assert "Filtered to run" in body_a

    # Same URL -> byte-identical render.
    body_a_again = _strip_style(claimable.render_body(runs_root, f"run_id={RUN_A}"))
    assert body_a == body_a_again

    body_all = _strip_style(claimable.render_body(runs_root))
    assert "<b>3</b> judged" in body_all


def test_run_id_filter_drops_and_reports_an_unrecognised_value(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)

    body = _strip_style(claimable.render_body(runs_root, "run_id=not-a-real-run"))
    assert "isn't a run id loaded from this runs directory" in html.unescape(body)
    assert "<b>3</b> judged" in body  # the bad value was dropped, not applied


# --- AC6: row expansion needs no scripting ---------------------------------


def test_row_expansion_needs_no_scripting(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_fixture(runs_root)
    body = claimable.render_body(runs_root)
    assert "<script" not in body
    assert "<details" in body
    assert "<summary>" in body


# --- AC7: no fixture hostname added by this story is a real third-party ---
# name.


def test_fixture_hostnames_are_rfc2606_placeholders():
    for host in (ONE_HOST, MOVED_HOST):
        assert host.rsplit(".", 1)[-1] == "example"
