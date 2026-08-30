"""R03: /review renders two queues, grouped before listed.

Offline throughout: every run directory is built fresh under `tmp_path`,
the census db is the same tiny fixture snapshot every other server test
uses, and no host/resolver/claude is ever touched.
"""
import http.client
import json
import os
import re
import subprocess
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


def _host_null_row(target_id, rdap_status="INCONCLUSIVE"):
    """The exact shape s4_takeover.py writes for a DEAD_A_RECORD target with
    no dark hostname to judge: host None, a shared review-flagged verdict
    constant, and an rdap_status that is a hardcoded literal - never a
    lookup result - beside it."""
    return {
        "target_id": target_id,
        "host": None,
        "resolution_status": "DEAD_A_RECORD",
        "rdap_status": rdap_status,
        "judged_host": None,
        "provenance": None,
        "checked_at": "2026-08-22T00:00:00Z",
        "verdict": {
            "takeoverable": False, "method": "NONE", "platform": None,
            "confidence": "low", "review": True,
        },
    }


def _extract_group_block(body, label_prefix):
    """The `<div class="grp">...</div>` block whose header starts with
    `label_prefix`, located structurally by counting div open/close tags
    from the match, never by a page-wide substring search - the registry
    status string legitimately appears elsewhere on the page, on rows
    where it is a real lookup result."""
    marker = f'<span>{label_prefix}'
    hd_start = body.index(marker)
    start = body.rindex('<div class="grp">', 0, hd_start)
    pos = start
    depth = 0
    while True:
        next_open = body.find("<div", pos)
        next_close = body.find("</div>", pos)
        if next_close == -1:
            raise AssertionError("unbalanced div nesting in rendered body")
        if next_open != -1 and next_open < next_close:
            depth += 1
            pos = next_open + 4
        else:
            depth -= 1
            pos = next_close + len("</div>")
            if depth == 0:
                return body[start:pos]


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
    # Both totals appear, each accompanied by a word naming its grain (R20:
    # "rows" alone does not distinguish host-grain from target-grain).
    assert re.search(r'<span class="n">2</span>\s*host-grain verify rows', body)
    assert re.search(r'<span class="n">3</span>\s*host-grain resolve rows', body)
    assert re.search(r'<span class="n">0</span>\s*target-grain resolve rows', body)


# --- AC2: smallest group first, read by document position ---

def test_groups_render_smallest_first_by_document_position(tmp_path):
    # F18: the old fixture labelled its 1/3/40-row groups Alpha/Beta/Gamma -
    # alphabetical order that happens to already match size order, so a
    # regression to sorting by label instead of by count would render
    # identically and this test would stay green. Labels below are chosen so
    # alphabetical order is the exact REVERSE of size order: "Zulu" (1 row)
    # sorts last alphabetically but must render first; "Alpha" (40 rows)
    # sorts first alphabetically but must render last.
    runs_root = str(tmp_path / "runs")
    rows = []
    for i in range(40):
        rows.append(_verdict_row(
            f"gamma{i}.example:443", f"gamma{i}.example", "RESOLVES",
            "PROVIDER_FINGERPRINT", "Alpha40Co", "low", review_flag=True,
        ))
    for i in range(3):
        rows.append(_verdict_row(
            f"beta{i}.example:443", f"beta{i}.example", "RESOLVES",
            "PROVIDER_FINGERPRINT", "Mike3Co", "low", review_flag=True,
        ))
    rows.append(_verdict_row(
        "alpha0.example:443", "alpha0.example", "RESOLVES",
        "PROVIDER_FINGERPRINT", "Zulu1Co", "low", review_flag=True,
    ))
    _write_run(runs_root, "2026-08-22-order-run", rows)

    body = review.render_body(runs_root)

    # Alphabetically: Alpha40Co < Mike3Co < Zulu1Co - the opposite of the
    # expected size order (1, 3, 40), so the two orderings are distinguishable.
    pos_smallest = body.index("Zulu1Co")
    pos_middle = body.index("Mike3Co")
    pos_largest = body.index("Alpha40Co")
    assert pos_smallest < pos_middle < pos_largest, \
        "expected document order: 1-group, 3-group, 40-group"


# --- AC3: an unlisted platform still groups correctly (grouping is computed, not enumerated) ---

def test_unlisted_platform_still_groups_with_the_right_count(tmp_path):
    runs_root = str(tmp_path / "runs")
    platform_name = "QuantumFooBarPlatform"
    # Confirm the fixture's own premise: this name is not in platforms.json or
    # anywhere else in the repo's LIVE source. The tracked set IS that scope -
    # the guard catches a hardcoded platform list, and a hardcoded list only
    # ships if it is committed. The os.walk this replaced read every gitignored
    # byte in the tree too (runs/, out/, data/: 4.7 GB, 33s) to reach the same
    # ~500 source files. Same NUL-terminated `git ls-files -z` idiom as
    # tests/test_detection_only.py, for the same reason: a tracked filename can
    # contain a space but never a NUL.
    repo_root = os.path.dirname(HERE)
    tracked = [p for p in subprocess.run(
        ["git", "-C", repo_root, "ls-files", "-z"],
        capture_output=True, text=True, check=True).stdout.split("\0") if p]
    for rel in tracked:
        # archive/ holds CLOSED records - the v1 PRD and its narration log - and
        # progress.txt is the ralph loop's live narration log. Both necessarily
        # quote this fixture's sentinel while describing this very test, and
        # neither is the "hardcoded platform list" the assertion exists to catch.
        if rel.startswith("archive/") or os.path.basename(rel) in (
                os.path.basename(__file__), "progress.txt"):
            continue
        try:
            # ponytail: no suffix skip-list for binaries - the five tracked PNGs
            # are exactly the files that raise here, so the except covers them.
            with open(os.path.join(repo_root, rel), "r") as f:
                assert platform_name not in f.read(), rel
        except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
            continue

    rows = [
        _verdict_row(f"quantum{i}.example:443", f"quantum{i}.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", platform_name, "low", review_flag=True)
        for i in range(5)
    ]
    _write_run(runs_root, "2026-08-22-unlisted-run", rows)

    body = review.render_body(runs_root)
    match = re.search(
        rf'<span>{re.escape(platform_name)} . RESOLVES</span></a><span class="n">(\d+)</span>',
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
        r'<div class="grp"><div class="hd"><a href="[^"]*"><span>.*?</span></a>'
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


# --- R04: the 533 host-NULL rows render as unadjudicated, never as a failed lookup ---

def test_host_null_group_block_carries_no_registry_status_string(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row(f"dead{i}.example:443") for i in range(5)]
    # A normal, host-carrying group in the same queue - proves the registry
    # status string is free to appear elsewhere on the page; it must simply
    # be absent from the host-NULL group's own block.
    rows.append(_verdict_row("resolve1.example:443", "resolve1.example", "RESOLVES",
                              "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True))
    _write_run(runs_root, "2026-08-22-hostnull-run", rows)

    body = review.render_body(runs_root)
    block = _extract_group_block(body, "No dark name")

    lowered = block.lower()
    for forbidden in ("inconclusive", "registered", "unregistered", "registry",
                       "confidence", "expired"):
        assert forbidden not in lowered, (forbidden, block)


def test_host_null_group_has_no_lookup_or_relookup_control(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row(f"dead{i}.example:443") for i in range(3)]
    _write_run(runs_root, "2026-08-22-hostnull-nocontrol-run", rows)

    body = review.render_body(runs_root)
    block = _extract_group_block(body, "No dark name")

    # R13: the group header now carries an <a> navigating to a
    # representative member - navigation, not a decision control. The
    # ban on lookup/decision controls applies to everything past the
    # header (the group's body), which must still carry none.
    header_end = block.index("</div>") + len("</div>")
    header_html, body_html = block[:header_end], block[header_end:]
    assert "<button" not in header_html and "<form" not in header_html \
        and "<input" not in header_html, header_html
    for tag in ("<a ", "<a>", "<button", "<form", "<input"):
        assert tag not in body_html, (tag, body_html)


def test_host_null_rows_counted_once_and_absent_from_other_groups(tmp_path):
    runs_root = str(tmp_path / "runs")
    rows = [_host_null_row(f"dead{i}.example:443") for i in range(7)]
    rows += [
        _verdict_row(f"netlify{i}.example:443", f"netlify{i}.example", "RESOLVES",
                     "PROVIDER_FINGERPRINT", "Netlify", "low", review_flag=True)
        for i in range(4)
    ]
    _write_run(runs_root, "2026-08-22-hostnull-count-run", rows)

    body = review.render_body(runs_root)

    host_null_block = _extract_group_block(body, "No dark name")
    match = re.search(r'<span class="n">(\d+)</span>', host_null_block)
    assert match and int(match.group(1)) == 7

    netlify_block = _extract_group_block(body, "Netlify")
    assert netlify_block.count("<li>") == 4
    assert "dead" not in netlify_block

    # 7 host-null (target-grain) + 4 Netlify (host-grain), neither dropped
    # nor double-counted, and never summed into one combined total (R20).
    assert re.search(r'<span class="n">4</span>\s*host-grain resolve rows', body)
    assert re.search(r'<span class="n">7</span>\s*target-grain resolve rows', body)


def test_host_null_group_detected_from_absent_host_not_from_rdap_status(tmp_path):
    runs_root = str(tmp_path / "runs")
    # rdap_status deliberately NOT the INCONCLUSIVE constant - the group's
    # meaning must come from host being absent, never from this string.
    rows = [_host_null_row(f"dead{i}.example:443", rdap_status="REGISTERED") for i in range(2)]
    _write_run(runs_root, "2026-08-22-hostnull-oddstatus-run", rows)

    body = review.render_body(runs_root)
    block = _extract_group_block(body, "No dark name")

    assert "Nothing has been asked about these yet" in block
    assert "not an adjudication queue" in block.lower()
    lowered = block.lower()
    for forbidden in ("registered", "unregistered", "inconclusive"):
        assert forbidden not in lowered, (forbidden, block)
