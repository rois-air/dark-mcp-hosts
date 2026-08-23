"""R03: /review renders two queues, grouped before listed.

Offline throughout: every run directory is built fresh under `tmp_path`,
the census db is the same tiny fixture snapshot every other server test
uses, and no host/resolver/claude is ever touched.
"""
import http.client
import json
import os
import re
import threading

from analysis import load, review, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")


def _verdict_row(target_id, host, resolution_status, method, platform, confidence,
                  takeoverable=False, review_flag=False):
    return {
        "target_id": target_id,
        "host": host,
        "resolution_status": resolution_status,
        "rdap_status": "NOT_APPLICABLE",
        "judged_host": host,
        "provenance": "UNKNOWN",
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {
            "takeoverable": takeoverable,
            "method": method,
            "platform": platform,
            "confidence": confidence,
            "review": review_flag,
        },
    }


def _write_run(runs_root, run_id, rows):
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "04_verdicts.json"), "w") as f:
        json.dump(rows, f)
    return run_dir


def _strip_style(body):
    return re.sub(r"<style>.*?</style>", "", body, flags=re.DOTALL)


# --- AC1: driven over real HTTP, both queue totals present with their grain word ---

def test_review_route_over_http_shows_both_queue_totals_with_grain(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_DIR, db_path)

    runs_root = str(tmp_path / "runs")
    rows = [
        _verdict_row("verify1.example:443", "verify1.example", "DANGLING_CNAME",
                     "PROVIDER_FINGERPRINT", "Heroku", "medium", takeoverable=True),
        _verdict_row("verify2.example:443", "verify2.example", "NO_DNS",
                     "PROVIDER_FINGERPRINT", "Azure App Service", "medium", takeoverable=True),
        _verdict_row("resolve1.example:443", "resolve1.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
        _verdict_row("resolve2.example:443", "resolve2.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True),
        _verdict_row("resolve3.example:443", "resolve3.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Vercel", "low", review_flag=True),
    ]
    _write_run(runs_root, "2026-08-22-test-run", rows)

    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
        runs_dir=runs_root,
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            conn.request("GET", "/review")
            resp = conn.getresponse()
            assert resp.status == 200
            body = resp.read().decode("utf-8")
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    body = _strip_style(body)
    # Both totals appear, each accompanied by the word naming its grain (rows).
    assert re.search(r'<span class="n">2</span>\s*verify rows', body)
    assert re.search(r'<span class="n">3</span>\s*resolve rows', body)


# --- AC2: smallest group first, read by document position ---

def test_groups_render_smallest_first_by_document_position(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = []
    for i in range(40):
        rows.append(_verdict_row(
            f"gamma{i}.example:443", f"gamma{i}.example", "RESOLVES",
            "PROVIDER_FINGERPRINT", "GammaCo", "low", review_flag=True,
        ))
    for i in range(3):
        rows.append(_verdict_row(
            f"beta{i}.example:443", f"beta{i}.example", "RESOLVES",
            "PROVIDER_FINGERPRINT", "BetaCo", "low", review_flag=True,
        ))
    rows.append(_verdict_row(
        "alpha0.example:443", "alpha0.example", "RESOLVES",
        "PROVIDER_FINGERPRINT", "AlphaCo", "low", review_flag=True,
    ))
    _write_run(runs_root, "2026-08-22-order-run", rows)

    body = review.render_body(runs_root)

    pos_alpha = body.index("AlphaCo &#183; RESOLVES") if "AlphaCo &#183; RESOLVES" in body \
        else body.index("AlphaCo")
    pos_beta = body.index("BetaCo")
    pos_gamma = body.index("GammaCo")
    assert pos_alpha < pos_beta < pos_gamma, "expected document order: 1-group, 3-group, 40-group"


# --- AC3: an unlisted platform still groups correctly (grouping is computed, not enumerated) ---

def test_unlisted_platform_still_groups_with_the_right_count(tmp_path):
    runs_root = str(tmp_path / "runs")
    platform_name = "QuantumFooBarPlatform"
    # Confirm the fixture's own premise: this name is not in platforms.json
    # or anywhere else in the repo's source.
    repo_root = os.path.dirname(HERE)
    for dirpath, _dirnames, filenames in os.walk(repo_root):
        if any(part in dirpath for part in (".git", "snapshots", "analysis-db", "__pycache__")):
            continue
        for filename in filenames:
            # progress.txt is the ralph loop's narration log, not a source list: it
            # necessarily quotes this fixture's own sentinel string when describing
            # this very test, which is not the "hardcoded platform list" the
            # assertion exists to catch.
            if filename in (os.path.basename(__file__), "progress.txt"):
                continue
            path = os.path.join(dirpath, filename)
            try:
                with open(path, "r", errors="ignore") as f:
                    assert platform_name not in f.read(), path
            except (UnicodeDecodeError, IsADirectoryError, PermissionError):
                continue

    rows = [
        _verdict_row(f"quantum{i}.example:443", f"quantum{i}.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", platform_name, "low", review_flag=True)
        for i in range(5)
    ]
    _write_run(runs_root, "2026-08-22-unlisted-run", rows)

    body = review.render_body(runs_root)
    match = re.search(
        rf'<span>{re.escape(platform_name)} . RESOLVES</span><span class="n">(\d+)</span>',
        body,
    )
    assert match, body
    assert int(match.group(1)) == 5


# --- AC4: every group's header count equals the number of rows it expands to ---

def test_group_header_count_matches_its_own_row_list(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = []
    for i in range(1):
        rows.append(_verdict_row(f"a{i}.example:443", f"a{i}.example", "RESOLVES",
                                  "PROVIDER_FINGERPRINT", "AlphaCo", "low", review_flag=True))
    for i in range(3):
        rows.append(_verdict_row(f"b{i}.example:443", f"b{i}.example", "RESOLVES",
                                  "PROVIDER_FINGERPRINT", "BetaCo", "low", review_flag=True))
    for i in range(7):
        rows.append(_verdict_row(f"c{i}.example:443", f"c{i}.example", "DANGLING_CNAME",
                                  "PROVIDER_FINGERPRINT", "GammaCo", "medium", takeoverable=True))
    _write_run(runs_root, "2026-08-22-count-run", rows)

    body = review.render_body(runs_root)

    groups = re.findall(
        r'<div class="grp"><div class="hd"><span>.*?</span>'
        r'<span class="n">(\d+)</span></div><ul class="grp-rows">(.*?)</ul></div>',
        body, flags=re.DOTALL,
    )
    assert len(groups) == 3
    for count_str, rows_html in groups:
        li_count = len(re.findall(r"<li>", rows_html))
        assert li_count == int(count_str), (count_str, rows_html)


def test_no_run_directories_renders_a_reason_not_an_empty_page():
    body = review.render_body(None)
    assert "No stage-4 verdicts" in body
