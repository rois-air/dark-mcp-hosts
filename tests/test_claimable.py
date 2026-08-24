"""RV25: the claimable-endpoints page over runs/ - RV24's two axes rendered
with a provenance line, a two-question ladder and one section per claim
mechanism.

Fixture rows/hostnames below are SYNTHETIC, written fresh for this story
(never copied out of runs/ or snapshots/, which this repo has no network
path to and must never commit third-party hostnames from) - every hostname
ends in `.example`, RFC 2606 reserved, exactly like test_claim_axes.py's own
fixtures.
"""
import http.client
import json
import os
import re
import threading

from analysis import claim_axes, claimable, load, review, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

# --- fixture builders -------------------------------------------------------


def _verdict(**kw):
    base = {"takeoverable": False, "method": "NONE", "platform": None,
            "confidence": "low", "review": False}
    base.update(kw)
    return base


def _row(target_id, host, resolution_status, checked_at, verdict):
    return {
        "target_id": target_id, "host": host,
        "resolution_status": resolution_status, "rdap_status": "NOT_APPLICABLE",
        "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": checked_at, "verdict": verdict,
    }


def _write_run(runs_root, run_id, rows, platforms_db=None, seed_rows=None, capture_times=None):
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
    if capture_times is not None:
        with open(os.path.join(run_dir, "02_captures.jsonl"), "w") as f:
            for target_id, observed_at in capture_times:
                f.write(json.dumps({"target_id": target_id, "observed_at": observed_at}) + "\n")
    return run_dir


def _build_main_fixture(runs_root):
    """4 rows over 2 runs, each run judged against its OWN platforms.json,
    chosen to land on 4 distinct vacancy states and 4 distinct claim tiers
    (with several tiers left at zero on purpose, to exercise AC2)."""
    _write_run(
        runs_root, "2026-08-22-run-a",
        rows=[
            _row("buyable1.example:443", "buyable1.example", "NO_DNS",
                 "2026-08-22T00:00:00Z",
                 _verdict(takeoverable=True, method="RDAP_UNREGISTERED",
                           confidence="high", reason="rdap_unregistered_domain")),
            _row("dangling1.example:443", "dangling1.example", "DANGLING_CNAME",
                 "2026-08-22T00:00:00Z",
                 _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                           reason="dark_name_platform_match")),
            _row("occupied1.example:443", "occupied1.example", "RESOLVES",
                 "2026-08-22T00:00:00Z",
                 _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                           confidence="high", reason="resolving_name_occupied")),
        ],
        platforms_db=[{"platform": "ExampleHost", "claim_tenant_slot": False,
                        "claim_custom_domain": False, "tenant_slot_exception_pattern": None}],
        seed_rows=[{"target_id": "buyable1.example:443"},
                   {"target_id": "dangling1.example:443"},
                   {"target_id": "occupied1.example:443"}],
        capture_times=[("buyable1.example:443", "2026-08-10T00:00:00Z"),
                       ("dangling1.example:443", "2026-08-11T00:00:00Z")],
    )
    _write_run(
        runs_root, "2026-08-24-run-b",
        rows=[
            _row("claimable1.example:443", "claimable1.example", "RESOLVES",
                 "2026-08-24T00:00:00Z",
                 _verdict(takeoverable=True, method="PROVIDER_FINGERPRINT",
                           platform="ExampleSlots", confidence="high",
                           reason="resolving_mechanism_confirmed")),
        ],
        platforms_db=[{"platform": "ExampleSlots", "claim_tenant_slot": True,
                        "claim_custom_domain": True, "tenant_slot_exception_pattern": None}],
        seed_rows=[{"target_id": "claimable1.example:443"}],
        capture_times=[("claimable1.example:443", "2026-08-16T00:00:00Z")],
    )


_EXPECTED_VACANCY = {
    claim_axes.VACANT_NAME_ABSENT: 1,
    claim_axes.VACANT_DANGLING_RESOURCE: 1,
    claim_axes.VACANT_DEAD_RECORD: 0,
    claim_axes.VACANT_PLATFORM_NOT_FOUND: 1,
    claim_axes.OCCUPIED: 1,
    claim_axes.UNKNOWN: 0,
}

_EXPECTED_CLAIM = {
    claim_axes.CLAIM_BUY_DOMAIN: 1,
    claim_axes.CLAIM_CLAIMABLE: 1,
    claim_axes.CLAIM_EXCLUDED_PROVIDER_ID: 0,
    claim_axes.CLAIM_DOCUMENTED_FALSE: 1,
    claim_axes.CLAIM_UNCONFIRMED: 0,
    claim_axes.CLAIM_NOT_APPLICABLE_OCCUPIED: 1,
    claim_axes.CLAIM_UNKNOWN: 0,
}


def _strip_style(body):
    return re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)


# --- AC1: every headline count equals a direct query over the fixture rows -

def test_headline_and_ladder_counts_match_a_direct_query(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_main_fixture(runs_root)

    rows = review.load_verdict_rows(runs_root)
    assert len(rows) == 4
    classified = claimable.classify_all(rows)
    assert claim_axes.vacancy_counts(classified) == _EXPECTED_VACANCY
    assert claim_axes.takeover_tier_counts(classified) == _EXPECTED_CLAIM

    body = claimable.render_body(runs_root)
    assert "<b>4</b> judged" in body
    # vacant = total - occupied - vacancy_unknown = 4 - 1 - 0 = 3
    assert "<b>3</b> vacant" in body
    assert "<b>1</b> occupied" in body
    # claimable = buy_domain + claimable = 1 + 1 = 2
    assert "<b>2</b> claimable" in body


def test_provenance_line_is_queried_not_hardcoded(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_main_fixture(runs_root)

    prov = claimable.provenance(runs_root)
    assert prov["run_count"] == 2
    assert prov["row_count"] == 4
    assert prov["recheck_window"] == ("2026-08-22T00:00:00Z", "2026-08-24T00:00:00Z")
    assert prov["capture_window"] == ("2026-08-10T00:00:00Z", "2026-08-16T00:00:00Z")
    assert prov["seed_size"] == 4

    body = _strip_style(claimable.render_body(runs_root))
    assert "2 run directories loaded" in body
    assert "2026-08-10T00:00:00Z to 2026-08-16T00:00:00Z" in body
    assert "2026-08-22T00:00:00Z to 2026-08-24T00:00:00Z" in body
    assert "seed size 4" in body


# --- AC2: a zero-row tier still renders with a zero, never vanishes --------

def test_zero_row_tiers_still_render_with_a_zero(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_main_fixture(runs_root)

    body = _strip_style(claimable.render_body(runs_root))
    # VACANT_DEAD_RECORD and UNKNOWN are 0 in this fixture but must still
    # appear as ladder rows naming their own tier, not be dropped.
    assert re.search(r'<td class="n">0</td><td>Dead record</td>', body)
    assert re.search(r'<td class="n">0</td><td>Unknown</td>', body)
    # And the mechanism section for a zero-count tier still renders, with an
    # explicit "no rows" note rather than silently disappearing.
    assert "Unconfirmed mechanism &mdash; 0 rows" in body
    assert "No rows in this tier in the runs currently loaded." in body


# --- AC3: the ladder counts, summed, equal the population the lede claims -

def test_ladder_counts_sum_to_the_claimed_population(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_main_fixture(runs_root)

    rows = review.load_verdict_rows(runs_root)
    classified = claimable.classify_all(rows)
    total = len(classified)
    assert total == 4
    assert sum(claim_axes.vacancy_counts(classified).values()) == total
    assert sum(claim_axes.takeover_tier_counts(classified).values()) == total

    # render_body performs this same assertion internally (PartitionMismatch
    # on failure) - it must not raise for a well-formed fixture.
    claimable.render_body(runs_root)


def test_mismatched_ladder_raises_loudly_naming_the_gap():
    ladder = [(claim_axes.VACANT_NAME_ABSENT, 2, "prose")]
    try:
        claimable._assert_partition("vacancy ladder", ladder, expected_total=3)
    except claimable.PartitionMismatch as exc:
        assert "vacancy ladder" in str(exc)
        assert "2" in str(exc) and "3" in str(exc)
    else:
        raise AssertionError("expected PartitionMismatch")


# --- AC4: an attacker-controlled hostname is escaped, never live HTML -----

def test_html_in_a_hostname_is_escaped_never_rendered_live(tmp_path):
    runs_root = str(tmp_path / "runs")
    evil_host = "<b>evil</b>.example"
    _write_run(
        runs_root, "2026-08-22-evil-run",
        rows=[
            _row(f"{evil_host}:443", evil_host, "RESOLVES", "2026-08-22T00:00:00Z",
                 _verdict(reason="no_platform_match")),
        ],
    )

    body = claimable.render_body(runs_root)
    assert evil_host not in body
    assert "&lt;b&gt;evil&lt;/b&gt;.example" in body


# --- AC5: runs/ absent/unconfigured/empty renders an explicit empty state -

def test_unconfigured_runs_dir_renders_explicit_empty_state():
    body = claimable.render_body(None)
    assert "Not configured" in body
    assert "judged" not in body


def test_absent_runs_dir_renders_explicit_empty_state(tmp_path):
    body = claimable.render_body(str(tmp_path / "does-not-exist"))
    assert "Directory absent" in body
    assert "judged" not in body


def test_empty_runs_dir_renders_explicit_empty_state(tmp_path):
    runs_root = tmp_path / "runs"
    runs_root.mkdir()
    body = claimable.render_body(str(runs_root))
    assert "Configured but empty" in body
    assert "judged" not in body


# --- AC6: nothing under runs/ is ever opened for writing -------------------

def test_render_body_never_writes_under_runs_dir(tmp_path):
    runs_root = str(tmp_path / "runs")
    _build_main_fixture(runs_root)

    before = {}
    for root, _dirs, files in os.walk(runs_root):
        for name in files:
            p = os.path.join(root, name)
            st = os.stat(p)
            before[p] = (st.st_mtime_ns, st.st_size)

    claimable.render_body(runs_root)
    claimable.provenance(runs_root)

    after = {}
    for root, _dirs, files in os.walk(runs_root):
        for name in files:
            p = os.path.join(root, name)
            st = os.stat(p)
            after[p] = (st.st_mtime_ns, st.st_size)

    assert after == before


# --- AC7: no fixture hostname added by this story is a real third-party name

_ALLOWED_PLACEHOLDER_TLDS = {"example", "test", "invalid", "localhost"}


def _fixture_hostnames():
    hosts = []
    for row_fn_result in (
        _row("buyable1.example:443", "buyable1.example", "NO_DNS", "x", _verdict()),
        _row("dangling1.example:443", "dangling1.example", "DANGLING_CNAME", "x", _verdict()),
        _row("occupied1.example:443", "occupied1.example", "RESOLVES", "x", _verdict()),
        _row("claimable1.example:443", "claimable1.example", "RESOLVES", "x", _verdict()),
    ):
        hosts.append(row_fn_result["target_id"].rsplit(":", 1)[0])
        if row_fn_result["host"]:
            hosts.append(row_fn_result["host"])
    hosts.append("<b>evil</b>.example")
    return hosts


def test_fixture_hostnames_are_rfc2606_placeholders():
    def _tld(host):
        # Strip any HTML the AC4 fixture deliberately embeds before taking
        # the TLD - the guard is about the DOMAIN this test data claims to
        # be, not about the markup used to prove escaping works.
        stripped = re.sub(r"<[^>]*>", "", host)
        return stripped.rsplit(".", 1)[-1].lower()

    bad = [h for h in _fixture_hostnames() if _tld(h) not in _ALLOWED_PLACEHOLDER_TLDS]
    assert not bad, f"fixture hostname(s) not an RFC 2606 placeholder: {bad}"


# --- route wiring: /claimable is a real route serving the page over HTTP ---

def test_claimable_route_serves_the_page_over_http(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)
    runs_root = str(tmp_path / "runs")
    _build_main_fixture(runs_root)

    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_root,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            conn.request("GET", "/claimable")
            resp = conn.getresponse()
            assert resp.status == 200
            body = resp.read().decode("utf-8")
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    assert "Claimable MCP endpoints" in body
    assert 'aria-selected="true">Claimable</a>' in body
