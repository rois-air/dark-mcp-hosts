import errno
import html
import http.client
import json
import os
import re
import shutil
import socket
import sqlite3
import threading
import time
from urllib.parse import urlencode

import pytest

from analysis import load, server, targets

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_DIR_2 = os.path.join(HERE, "fixtures", "analysis_snapshot_2")
# D03's own overlap fixture pair - shared.example:443 is seen by both, so
# these two (unlike every other fixture pair in this file) actually exercise
# cross-run overlap, which is where the funnel's deduplicated-union figure
# and a run's own raw `state` count are provably NOT the same number.
FIXTURE_RUN1 = os.path.join(HERE, "fixtures", "analysis_snapshot_3")
FIXTURE_RUN2 = os.path.join(HERE, "fixtures", "analysis_snapshot_4")
# D40's own pair: each carries a seed-less `state` row, one shaped like the
# real census's upstream host+path concatenation defect (repeated across
# both runs, so total != distinct - the real 19-vs-16 shape), one that isn't.
FIXTURE_D40_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d40_corrupt")
FIXTURE_D40_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d40_corrupt_2")


def _db_with(tmp_path, *snapshot_dirs):
    db_path = str(tmp_path / "census.sqlite")
    for snapshot_dir in snapshot_dirs:
        load.load_snapshot(snapshot_dir, db_path)
    return db_path


def _running_server(db_path, snapshots_root="/nonexistent/snapshots-root-for-tests", run_fn=None, watch_dir=None):
    # Never fall through to the real `snapshots/` (a symlink to machine-local,
    # gitignored data) - tests must be offline and pin their own root.
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root=snapshots_root, run_fn=run_fn, watch_dir=watch_dir,
    )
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


def _post(srv, path, fields):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        body = urlencode(fields)
        conn.request("POST", path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


class _FakeCompleted:
    def __init__(self, stdout):
        self.stdout = stdout


def _envelope(result_text):
    return json.dumps({"result": result_text})


def _fake_llm(replies):
    """A run_fn for chat.py's subprocess seam, entirely in-process - no test
    in this file spawns the real `claude` binary (test_no_test_spawns_the_claude_binary
    guards it via AST, same mechanism as test_analysis_chat.py)."""
    calls = []

    def fn(argv, **kwargs):
        calls.append(argv)
        idx = min(len(calls) - 1, len(replies) - 1)
        return _FakeCompleted(replies[idx])

    return fn, calls


def test_index_returns_200_against_fixture_db(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        status, _ = _get(srv, "/")
        assert status == 200
    finally:
        srv.shutdown()
        srv.server_close()


def test_bind_address_is_127_0_0_1_only(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = server.make_server(port=0, db_path=db_path)
    try:
        assert srv.server_address[0] == "127.0.0.1"
    finally:
        srv.server_close()

    import inspect
    assert "host" not in inspect.signature(server.make_server).parameters


def test_serve_watch_dir_defaults_to_the_repos_own_watch_directory():
    # D33: default --watch-dir to the repo's watch/ rather than None, so a
    # deployment that never passes the flag lands in the "directory absent"
    # case (this repo has no watch/ yet) rather than "not configured" -
    # distinct absence causes funnel.py's takeoverable rung must tell apart.
    from analysis import __main__ as cli

    args = cli._build_parser().parse_args(["serve"])
    assert args.watch_dir == str(cli.REPO_ROOT / "watch")
    assert args.watch_dir is not None


def test_serve_watch_dir_can_be_explicitly_unset(tmp_path):
    from analysis import __main__ as cli

    args = cli._build_parser().parse_args(["serve", "--watch-dir", ""])
    assert args.watch_dir == ""


def test_missing_database_prints_loader_instruction_and_exits_nonzero(capsys, tmp_path):
    from analysis import __main__ as cli

    missing_db = str(tmp_path / "nope.sqlite")
    with pytest.raises(SystemExit) as exc:
        cli.main(["serve", "--db", missing_db])
    assert exc.value.code != 0
    assert "python -m analysis load" in capsys.readouterr().err


def test_stale_materialisation_prints_rebuild_instruction_and_exits_nonzero(capsys, tmp_path):
    """D18 acceptance: 'if the materialised table is missing (a DB loaded by
    an older build), the server says so and names the command to rebuild -
    it does not fall back to the slow path and hang.' Simulate an
    older-build database by dropping the materialised `inventory` table
    (base tables stay, exactly what a pre-D18 database's base rows would
    look like once its own view-shaped `inventory` is torn down)."""
    from analysis import __main__ as cli

    db_path = _db_with(tmp_path, FIXTURE_DIR)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TABLE inventory")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(SystemExit) as exc:
        cli.main(["serve", "--db", db_path])
    assert exc.value.code != 0
    err = capsys.readouterr().err
    assert "python -m analysis load" in err
    assert db_path in err


def test_make_server_raises_stale_materialisation_error_not_a_hang(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("DROP TABLE inventory")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(server.StaleMaterialisationError):
        server.make_server(port=0, db_path=db_path)


def test_banner_lists_exactly_the_snapshots_present_in_the_db(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR, FIXTURE_DIR_2)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        assert "analysis_snapshot_2" in body
        assert "2 of 2 snapshots loaded" in body
        assert "Not loaded" not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_banner_names_a_not_loaded_snapshot_when_the_fixture_set_is_a_subset(tmp_path):
    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(FIXTURE_DIR_2, root / "analysis_snapshot_2")

    db_path = _db_with(tmp_path, str(root / "analysis_snapshot"))
    srv = _running_server(db_path, snapshots_root=str(root))
    try:
        _, body = _get(srv, "/")
        assert "1 of 2 snapshots loaded" in body
        assert "analysis_snapshot_2" in body
        assert "Not loaded" in body
        assert "1 of 2" in body.split("Not loaded")[1]
    finally:
        srv.shutdown()
        srv.server_close()


def test_banner_names_an_excluded_snapshot_distinctly_from_a_merely_not_loaded_one(tmp_path):
    """D19: a snapshot load_all skipped for a known, recorded reason must
    not render like a snapshot simply absent from the DB - the banner names
    the reason under a separate 'Excluded' label."""
    no_redirect_dir = os.path.join(HERE, "fixtures", "analysis_snapshot_no_redirect")
    root = tmp_path / "snapshots"
    root.mkdir()
    shutil.copytree(FIXTURE_DIR, root / "analysis_snapshot")
    shutil.copytree(no_redirect_dir, root / "analysis_snapshot_no_redirect")

    db_path = str(tmp_path / "census.sqlite")
    load.load_all(db_path=db_path, snapshots_root=str(root))

    srv = _running_server(db_path, snapshots_root=str(root))
    try:
        _, body = _get(srv, "/")
        assert "1 of 2 snapshots loaded" in body
        assert "Excluded" in body
        assert "analysis_snapshot_no_redirect" in body
        assert "final_host" in body and "final_path" in body
        # It must not also be counted as an unexplained "Not loaded" absence.
        assert "Not loaded" not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_checksum_status_reports_not_verifiable_snapshot_by_name(tmp_path):
    unsummed = tmp_path / "no_sums"
    shutil.copytree(FIXTURE_DIR, unsummed)
    os.remove(unsummed / "SHA256SUMS")

    db_path = _db_with(tmp_path, str(unsummed))
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        assert "not verifiable" in body
        assert "no_sums" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_rendered_html_has_no_external_http_reference(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for path in ("/", "/funnel", "/targets", "/runs", "/drill"):
            _, body = _get(srv, path)
            assert "http://" not in body
            assert "https://" not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_four_named_routes_return_200_and_drill_renders_the_chat(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for path in ("/funnel", "/targets", "/runs", "/drill"):
            status, _ = _get(srv, path)
            assert status == 200, path
        _, drill_body = _get(srv, "/drill")
        assert 'id="chat-form"' in drill_body
        assert "<form" in drill_body
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_pre_seeds_the_chat_from_a_followup_link(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        question = "Why are PaaS tenants so common here?"
        sql = "SELECT domain_class, count(*) FROM inventory GROUP BY domain_class"
        query = urlencode({"q": question, "sql": sql})
        _, body = _get(srv, f"/drill?{query}")
        assert f'value="{html.escape(question)}"' in body
        assert html.escape(sql) in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_drill_route_with_no_followup_params_renders_plain_chat_form(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill")
        assert 'id="chat-form"' in body
        assert 'class="ctx"' not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_unknown_route_is_404(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        status, _ = _get(srv, "/nope")
        assert status == 404
    finally:
        srv.shutdown()
        srv.server_close()


def test_head_on_index_returns_200_with_no_body_and_a_matching_content_length(tmp_path):
    # D57: with no do_HEAD, http.server's own dispatch falls through to a
    # bare 501 "Unsupported method" - HEAD is mandatory for an HTTP/1.1
    # server (RFC 7231 SS4.3.2).
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            conn.request("HEAD", "/")
            resp = conn.getresponse()
            status, content_length, body = resp.status, resp.getheader("Content-Length"), resp.read()
        finally:
            conn.close()
        assert status == 200
        assert body == b""
        get_status, get_body = _get(srv, "/")
        assert get_status == 200
        assert content_length == str(len(get_body.encode("utf-8")))
    finally:
        srv.shutdown()
        srv.server_close()


def test_head_on_unknown_route_returns_404(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            conn.request("HEAD", "/nope")
            resp = conn.getresponse()
            status, body = resp.status, resp.read()
        finally:
            conn.close()
        assert status == 404
        assert body == b""
    finally:
        srv.shutdown()
        srv.server_close()


def _raw_head(srv, path):
    # http.client is unusable here: per RFC 7231 SS4.3.2 it KNOWS a HEAD
    # response carries no body, so HTTPResponse.begin() forces length=0 and
    # .read() always returns b"" regardless of what bytes the server
    # actually put on the wire - it would pass even the leaking code this
    # test exists to catch. A raw socket sees exactly what was sent.
    # "Connection: close" makes end-of-body unambiguous: read to EOF.
    with socket.create_connection(srv.server_address, timeout=5) as sock:
        sock.sendall(f"HEAD {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n".encode())
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    header_bytes, _, body_bytes = raw.partition(b"\r\n\r\n")
    lines = header_bytes.split(b"\r\n")
    status = int(lines[0].decode().split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            name, _, value = line.partition(b":")
            headers[name.decode().strip().lower()] = value.decode().strip()
    return status, headers, body_bytes


def test_head_matches_get_across_every_route_including_the_500_path(tmp_path, monkeypatch):
    # D80: do_HEAD's exception branch used to call _send_error() with its
    # default write_body=True, so a HEAD that hit a render exception got
    # the equivalent GET's headers (correct - same status, same
    # Content-Length) but a full error body anyway (RFC 7231 SS4.3.2
    # forbids a body on any HEAD response). Covers all four tabs plus the
    # unknown-path 404, first on the happy path, then with each tab's own
    # render function forced to raise.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)

    def _assert_head_matches_get(path):
        head_status, head_headers, head_body = _raw_head(srv, path)
        get_status, get_body = _get(srv, path)
        assert head_status == get_status
        assert head_body == b""
        assert head_headers.get("content-length") == str(len(get_body.encode("utf-8")))

    try:
        for path in ("/funnel", "/targets", "/runs", "/drill", "/nope"):
            _assert_head_matches_get(path)

        def _boom(*args, **kwargs):
            raise RuntimeError("synthetic HEAD 500 for D80")

        for path, module, attr in (
            ("/funnel?d80=1", server.funnel, "render_body"),
            ("/targets?d80=1", server.targets, "render_body"),
            ("/runs?d80=1", server.runs, "render_runs_body"),
            ("/drill?d80=1", server.runs, "render_drilldown_body"),
        ):
            # A distinct query string busts the page cache stored by the
            # happy-path loop above - otherwise the cached 200 masks the
            # exception entirely and this loop tests nothing.
            monkeypatch.setattr(module, attr, _boom)
            _assert_head_matches_get(path)
            get_status, _ = _get(srv, path)
            assert get_status == 500
    finally:
        srv.shutdown()
        srv.server_close()


def test_post_to_a_get_only_route_is_405_with_allow_header(tmp_path):
    # D57: this used to be a bare 404 - the route exists (GET works fine on
    # it), only POST doesn't, which is what 405 + Allow (RFC 7231 SS6.5.5)
    # names. D110: the route also serves HEAD (D80), so a literal "GET"
    # Allow header denies a method the route actually supports - it must
    # list every method the route really serves.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        status, _ = _post(srv, "/funnel", {"q": "anything"})
        assert status == 405
        conn = http.client.HTTPConnection(*srv.server_address)
        try:
            conn.request("POST", "/targets", body="")
            resp = conn.getresponse()
            assert resp.status == 405
            assert resp.getheader("Allow") == "GET, HEAD"
            resp.read()
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_post_to_an_unknown_route_is_still_404_not_405(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        status, _ = _post(srv, "/nope", {"q": "anything"})
        assert status == 404
    finally:
        srv.shutdown()
        srv.server_close()


# D29 - a malformed query string or an unhandled render exception must
# never drop the connection (HTTP 000, no body). do_GET/do_POST wrap every
# render path in try/except and answer with a named 500 page instead.

def test_an_injected_render_exception_returns_500_naming_the_failure(tmp_path, monkeypatch):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        def _boom(*args, **kwargs):
            raise RuntimeError("synthetic render failure for D29")

        monkeypatch.setattr(server.funnel, "render_body", _boom)
        status, body = _get(srv, "/funnel")
        assert status == 500
        assert "RuntimeError" in body
        assert "synthetic render failure for D29" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_an_injected_post_render_exception_returns_500_not_a_dropped_connection(tmp_path, monkeypatch):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        def _boom(*args, **kwargs):
            raise RuntimeError("synthetic post failure for D29")

        monkeypatch.setattr(server.runs, "render_drilldown_body", _boom)
        status, body = _post(srv, "/drill", {"q": ""})
        assert status == 500
        assert "RuntimeError" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_malformed_targets_query_string_returns_200_not_a_dropped_connection(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for query in ("page=abc", "page=-1", "page=999999", "mcp_confidence=not-a-real-tier"):
            status, _ = _get(srv, f"/targets?{query}")
            assert status == 200, query
    finally:
        srv.shutdown()
        srv.server_close()


# D75: every one of these 14 parameters returned a live HTTP 500
# (BarePercentageError) when its value contained a '%' - the guard ran over
# the WHOLE page, and the visitor's own value (never developer prose) is
# what carried the '%' into a rejection or empty-result note. Parametrised
# over the module's own key list, per the story's own criterion, so a new
# filter added without a matching entry here fails instead of going
# unchecked.
_D75_KEYS = sorted(targets.FILTER_KEYS) + ["page", "page_size"]


@pytest.mark.parametrize("key", _D75_KEYS)
def test_a_percent_in_any_targets_filter_value_renders_200_with_the_value_intact(tmp_path, key):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, f"/targets?{key}=a%25b")
        assert status == 200, key
        assert "<title>500" not in body
        unescaped = html.unescape(body)
        # Rendered literally somewhere in a rejection/empty-result note or
        # (for `host`) the search box's own value= attribute - never
        # swallowed, never crashing the route.
        assert "a%b" in unescaped, body
    finally:
        srv.shutdown()
        srv.server_close()


def test_targets_guard_still_rejects_a_reintroduced_bare_percentage_in_card_text(tmp_path, monkeypatch):
    # D75's fix scopes the guard to `form_html + caveats_html` so a visitor's
    # echoed value can't trip it - this pins that the guard still catches a
    # genuine bug in that developer-authored text, so the fix is a scoping
    # change, not a disabling of the check.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    conn = sqlite3.connect(db_path)
    monkeypatch.setattr(targets, "_checked_at_caveat", lambda conn: "a bare 50% caveat, never vetted")
    with pytest.raises(targets.cards.BarePercentageError):
        targets.render_body(conn, "", now="2026-08-18T00:00:00+00:00")
    conn.close()


# D58 - four transport paths that returned 500 or hung on malformed input.
# All measured directly over a raw socket, because http.client validates
# some of these values itself before a request ever reaches the wire.

def _raw_request(srv, request_bytes, read_timeout=5):
    sock = socket.create_connection(srv.server_address, timeout=read_timeout)
    try:
        sock.sendall(request_bytes)
        chunks = []
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        except socket.timeout:
            pass
        return b"".join(chunks)
    finally:
        sock.close()


def _status_of(response_bytes):
    return int(response_bytes.split(b"\r\n", 1)[0].split(b" ")[1])


def test_page_overflow_boundary_around_2_pow_63_renders_200(tmp_path):
    # D54 already clamps _parse_page to MAX_SAFE_PAGE, well below the point
    # where (page - 1) * page_size could leave 64-bit signed range - this
    # pins the exact boundary D58 measured a 500 at before that clamp landed.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for page in (
            "99999999999999999999",
            str(2**63 - 1),
            str(2**63),
            str(2**63 + 1),
            "184467440737095517",
            "184467440737095518",
        ):
            status, _ = _get(srv, f"/targets?page={page}")
            assert status == 200, page
    finally:
        srv.shutdown()
        srv.server_close()


def test_malformed_content_length_returns_400_not_500(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for bad_length in ("abc", "-5", "1e2", "0x10", "5, 5"):
            request = (
                b"POST /drill HTTP/1.1\r\n"
                b"Host: x\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: " + bad_length.encode() + b"\r\n"
                b"Connection: close\r\n\r\n"
            )
            response = _raw_request(srv, request)
            assert _status_of(response) == 400, bad_length
    finally:
        srv.shutdown()
        srv.server_close()


def test_non_utf8_post_body_returns_400_not_500(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        body = b"q=" + bytes([0xFF, 0xFE])
        request = (
            b"POST /drill HTTP/1.1\r\n"
            b"Host: x\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )
        response = _raw_request(srv, request)
        assert _status_of(response) == 400
    finally:
        srv.shutdown()
        srv.server_close()


def test_half_open_post_is_closed_by_timeout_not_left_pinning_a_thread(tmp_path, monkeypatch):
    # D58: Handler.timeout was never set, so a POST that declares more bytes
    # than it sends never gets a response and pins a thread until the client
    # closes. Shrink the timeout so the test doesn't wait 30s for it to fire.
    monkeypatch.setattr(server.Handler, "timeout", 0.5)
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        before = threading.active_count()
        socks = []
        for _ in range(5):
            sock = socket.create_connection(srv.server_address, timeout=5)
            sock.sendall(
                b"POST /drill HTTP/1.1\r\n"
                b"Host: x\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n"
                b"Content-Length: 100\r\n\r\nXY"
            )
            socks.append(sock)
        peak = threading.active_count()
        assert peak > before

        deadline = time.monotonic() + 5
        after = peak
        while time.monotonic() < deadline:
            after = threading.active_count()
            if after <= before:
                break
            time.sleep(0.1)
        assert after <= before, f"threads still pinned: before={before} after={after}"
    finally:
        for sock in socks:
            sock.close()
        srv.shutdown()
        srv.server_close()


def test_backstop_500_still_fires_after_d58s_input_guards(tmp_path, monkeypatch):
    # D29's named-500 backstop must stay intact for genuine render failures -
    # D58's new guards sit in front of it, not instead of it.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        def _boom(*args, **kwargs):
            raise RuntimeError("synthetic post failure for D58")

        monkeypatch.setattr(server.runs, "render_drilldown_body", _boom)
        status, body = _post(srv, "/drill", {"q": ""})
        assert status == 500
        assert "RuntimeError" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_targets_and_drill_respond_consistently_to_a_bogus_snapshot(tmp_path):
    # D54: `/targets?snapshot=nope` used to silently empty the table (the
    # value was applied as a WHERE clause nothing matches) while
    # `/drill?snapshot=nope` correctly said "showing the latest" - the exact
    # cross-route inconsistency this story's requirement forbids. Neither
    # route may now apply an unrecognised snapshot silently: /targets drops
    # the filter (all snapshots), /drill falls back to the latest run - both
    # explain the substitution in a rendered note.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        t_status, t_body = _get(srv, "/targets?snapshot=nope")
        d_status, d_body = _get(srv, "/drill?snapshot=nope")
        assert t_status == 200 and d_status == 200
        assert "nope" in html.unescape(t_body)
        assert "nope" in html.unescape(d_body)
        # Never silently empty: the real (unfiltered) total still renders.
        assert "0 host rows under the active filter" not in t_body
    finally:
        srv.shutdown()
        srv.server_close()


def test_targets_caveats_state_their_scope_and_dont_contradict_the_kind_filter(tmp_path):
    # D56, verified over live HTTP: the Checked and IP-keyed/empty-date
    # caveats are computed over the whole census regardless of the active
    # filter, so under any filter they must say so rather than let a reader
    # assume they describe the filtered table sitting right above them; and
    # the IP caveat's claim that IP-keyed rows "appear in the default view
    # below" must flip once a Kind=name filter has actually removed them
    # from that view.
    FIXTURE_D09 = os.path.join(HERE, "fixtures", "analysis_snapshot_d09")
    db_path = _db_with(tmp_path, FIXTURE_D09)
    srv = _running_server(db_path)
    try:
        for query in ("", "host=multi", "mcp_confidence=CONFIRMED"):
            status, body = _get(srv, f"/targets?{query}")
            assert status == 200
            assert "not scoped to the filter above" in body

        _, unfiltered_body = _get(srv, "/targets")
        assert "appear in the default view below like any other host row" in unfiltered_body

        _, kind_name_body = _get(srv, "/targets?kind=name")
        assert "appear in the default view below like any other host row" not in kind_name_body
        assert "excluded from the view below by the active" in kind_name_body
    finally:
        srv.shutdown()
        srv.server_close()


def test_checked_caveat_number_word_matches_the_bucket_count_over_http(tmp_path):
    # D73: the caveat's opening sentence used to hardcode "three different
    # reasons" no matter how many of the four Takeover-column buckets it
    # then went on to enumerate. FIXTURE_DIR here has exactly two non-zero
    # buckets (not_dark, unstamped) at host-row grain - if the word were
    # still hardcoded this would render "three" and list only two, which is
    # exactly today's-bytes defect the story names.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets")
        assert status == 200
        assert "for up to two different reasons" in body
        assert "for up to three different reasons" not in body
        # both buckets it names must actually be present in the same body
        assert "were never in scope for a stage-4 verdict" in body
        assert "DO carry a stage-4 verdict" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_checked_caveat_number_word_rises_to_three_with_a_third_bucket_over_http(tmp_path):
    # Same route, a combined census with three non-zero buckets (not_dark,
    # never_checked, ip_na) - proves the word tracks the DB rather than
    # being pinned to whichever fixture the D73 fix was eyeballed against.
    db_path = _db_with(
        tmp_path,
        os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry"),
        os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web"),
        os.path.join(HERE, "fixtures", "analysis_snapshot_d09"),
        os.path.join(HERE, "fixtures", "analysis_snapshot_d08_extra"),
    )
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets")
        assert status == 200
        assert "for up to three different reasons" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_last_seen_source_options_partition_the_full_inventory_over_http(tmp_path):
    # D81: PROBE + SEED alone left the real census's 1,097 NULL-source rows
    # with no way to select them - ABSENT closes that (D57's fix, already in
    # analysis/targets.py). What was still missing is this check: parse the
    # axis's own rendered <option> values, never a hardcoded list, so a
    # future source added to the data without a matching option shows up as
    # a sum short of the unfiltered total rather than passing unnoticed.
    db_path = _db_with(tmp_path, os.path.join(HERE, "fixtures", "analysis_snapshot_d09"))
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets")
        assert status == 200
        select_match = re.search(r'<select name="last_seen_source">(.*?)</select>', body, re.S)
        assert select_match, "no last_seen_source control rendered"
        values = [v for v in re.findall(r'<option value="([^"]*)"', select_match.group(1)) if v]
        assert values, "no options found on the rendered control"

        def _host_row_total(resp_body):
            m = re.search(r'class="count">([\d,]+) host row', resp_body)
            assert m, "no host-row count rendered"
            return int(m.group(1).replace(",", ""))

        unfiltered_total = _host_row_total(body)
        summed = 0
        for value in values:
            _, filtered_body = _get(srv, f"/targets?last_seen_source={value}")
            summed += _host_row_total(filtered_body)
        assert summed == unfiltered_total
    finally:
        srv.shutdown()
        srv.server_close()


def test_dark_reachability_caveat_names_a_filter_that_actually_narrows_over_http(tmp_path):
    # D92: the caveat used to end "expand the row to see the dark port's own
    # resolution_status directly" - an instruction that presupposes the
    # reader already knows which of the 41,584 rows to expand, with no axis
    # on the page able to surface one. FIXTURE_D47 (analysis_snapshot_d47_rollup)
    # is D47's own fixture: hidden-dark.example is dark on :8080 but the
    # host-grain rollup shows it live via :443, exactly the row this
    # caveat's hand-off must be able to select on its own.
    FIXTURE_D47 = os.path.join(HERE, "fixtures", "analysis_snapshot_d47_rollup")
    db_path = _db_with(tmp_path, FIXTURE_D47)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/targets")
        assert status == 200
        assert 'href="/targets?dark_reach=hidden"' in body, (
            "the caveat must name a query parameter the reader can follow, "
            "not just an instruction to expand an already-found row"
        )

        def _host_row_total(resp_body):
            m = re.search(r'class="count">([\d,]+) host row', resp_body)
            assert m, "no host-row count rendered"
            return int(m.group(1).replace(",", ""))

        unfiltered_total = _host_row_total(body)
        _, filtered_body = _get(srv, "/targets?dark_reach=hidden")
        filtered_total = _host_row_total(filtered_body)
        assert 0 < filtered_total < unfiltered_total
        assert "hidden-dark.example" in filtered_body
        assert "plain-dark.example" not in filtered_body
    finally:
        srv.shutdown()
        srv.server_close()


def test_do_get_and_do_post_wrap_their_entire_body_in_a_try_except():
    # Structural guard, mirroring this project's other AST-based source
    # checks (test_detection_only, test_no_network_at_import): do_GET and
    # do_POST must each be a single try/except at the top level, so ANY
    # future route or parameter added inside cannot reintroduce a dropped
    # connection on an unhandled exception.
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(server))
    handler = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.ClassDef) and node.name == "Handler"
    )
    for name in ("do_GET", "do_POST"):
        method = next(
            node for node in ast.walk(handler)
            if isinstance(node, ast.FunctionDef) and node.name == name
        )
        assert len(method.body) == 1 and isinstance(method.body[0], ast.Try), (
            f"{name} must be a single top-level try/except"
        )
        assert method.body[0].handlers, f"{name}'s try has no except clause"


def test_refuses_to_start_on_a_port_already_in_use(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    occupied.bind(("127.0.0.1", 0))
    occupied.listen(1)
    port = occupied.getsockname()[1]
    try:
        with pytest.raises(OSError):
            server.make_server(port=port, db_path=db_path)
    finally:
        occupied.close()


def test_restarting_on_a_lingering_port_names_cause_and_remedy(capsys, tmp_path):
    # D115: `ss -ltn` shows nothing listening, yet a restart on the same
    # port fails - because allow_reuse_address is deliberately False (D07)
    # and the old socket is still draining TIME_WAIT. The operator's own
    # evidence (nothing listening) must not be left contradicting the
    # message; the port and the wording are both read from this run.
    from analysis import __main__ as cli

    db_path = _db_with(tmp_path, FIXTURE_DIR)
    occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    occupied.bind(("127.0.0.1", 0))
    occupied.listen(1)
    port = occupied.getsockname()[1]
    try:
        with pytest.raises(SystemExit) as exc:
            cli.main(["serve", "--db", db_path, "--port", str(port)])
    finally:
        occupied.close()
    assert exc.value.code != 0
    err = capsys.readouterr().err
    assert str(port) in err
    # the cause: reuse is off on purpose, not a stray process or a port
    # this run doesn't own
    assert "lingers" in err and "TIME_WAIT" in err
    # the remedy: another port works right now
    assert "--port" in err


def test_a_different_bind_oserror_still_gets_todays_plain_wording(tmp_path, capsys, monkeypatch):
    # The fix must not be a blanket rewrite of the OSError handler: any
    # cause other than EADDRINUSE (e.g. permission denied on a low port)
    # keeps exactly today's one-line message.
    from analysis import __main__ as cli

    db_path = _db_with(tmp_path, FIXTURE_DIR)

    def _raise_eacces(*args, **kwargs):
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(cli.server, "make_server", _raise_eacces)
    with pytest.raises(SystemExit) as exc:
        cli.main(["serve", "--db", db_path, "--port", "1"])
    assert exc.value.code != 0
    err = capsys.readouterr().err
    assert err == "cannot bind 127.0.0.1:1: [Errno 13] Permission denied\n"
    assert "lingers" not in err
    assert "--port to use" not in err


def test_allow_reuse_address_is_still_false_with_its_rationale_documented():
    # Reading the class attribute (not grepping the source for the literal
    # "= False") is what actually pins the behaviour - a grep can be fooled
    # by a comment or a docstring. The comment is checked separately so
    # that deleting *only* the comment (leaving the attribute untouched)
    # still fails this test.
    import inspect

    assert server.DashboardServer.allow_reuse_address is False

    lines = inspect.getsource(server).splitlines()
    attr_line = next(i for i, line in enumerate(lines) if "allow_reuse_address = False" in line)
    preceding = "\n".join(lines[max(0, attr_line - 8):attr_line])
    assert "D07" in preceding


# D20 - the stylesheet ported from mockup.html. Every assertion below reads
# the <style> block out of the RENDERED bytes (curl-equivalent), never
# server._STYLE directly - a D01-D19-style function-return check is exactly
# the defect this story exists to close.

_EXPECTED_SELECTORS = [
    ".card{", ".card h3{", ".card .means{",
    ".caveat{", ".caveat b{", ".danger{", ".danger b{",
    ".gloss{",
    ".stage{", ".stage .lab{", ".stage .val{", ".stage .big{",
    ".strip{", ".strip i{",
    ".legend{", ".legend span{", ".legend em{",
    ".bands{", ".band{", ".band .k{", ".band .v{",
    ".filters{", ".filters label{", ".filters select,.filters input{",
    ".pill{", ".pill.g{", ".pill.r{", ".pill.m{",
    ".count{", ".exp{",
    "tr.sub td{",
    ".null{",
    ".tblwrap{", ".tblwrap table{", ".tblwrap th,.tblwrap td{",
    ".mx td.d{", ".mx td.z{",
    ".chat{", ".chat .head{", ".chat .body{",
    ".msg{", ".msg .who{", ".msg.you .bub{",
    ".step{", ".step .t{",
    ".narr{",
    ".ask{", ".ask input{", ".ask button{",
    ".followups{", ".followups .lbl{", ".followups a{",
    ".note{",
    "table{", "th,td{", "tfoot td{", "details{", "summary{", "pre{",
]


def _style_block(body):
    start = body.index("<style>") + len("<style>")
    end = body.index("</style>")
    return body[start:end]


def _token_names(css_text):
    return set(re.findall(r"--([a-zA-Z0-9_-]+)\s*:", css_text))


def test_style_block_defines_every_component_selector(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for path in ("/", "/funnel", "/targets", "/runs", "/drill"):
            _, body = _get(srv, path)
            style = _style_block(body)
            for selector in _EXPECTED_SELECTORS:
                assert selector in style, f"{path}: missing {selector!r}"
    finally:
        srv.shutdown()
        srv.server_close()


# D42: the reverse direction of the check above - a ported CSS rule that
# nothing ever emits is exactly as dead as a class an element carries with
# no rule to style it (the `ctx`/`run-picker`/`run-funnel`/`run-funnels` gap
# this same story closed). Both directions are computed FRESH from `_STYLE`
# and from the RENDERED bytes every time - never a hand-copied list, which
# would just be a second place to go stale.

def _defined_classes(css_text):
    """Every class token a _STYLE selector names - '.pill.g{...}' yields
    both 'pill' and 'g' as independent tokens (good enough to answer "is
    this token ever emitted anywhere", the question this test asks; it does
    not check that they co-occur on one element). Only the text before each
    rule's own '{' is scanned, so a hex colour or a padding value can never
    read as a class."""
    classes = set()
    i = 0
    while True:
        brace = css_text.find("{", i)
        if brace == -1:
            break
        classes.update(re.findall(r"\.([a-zA-Z_][\w-]*)", css_text[i:brace]))
        close = css_text.find("}", brace)
        if close == -1:
            break
        i = close + 1
    return classes


def _emitted_classes(html_bodies):
    classes = set()
    for body in html_bodies:
        for attr in re.findall(r'class="([^"]*)"', body):
            classes.update(attr.split())
    return classes


# Every entry here is a real gap, named with why this test's own rendering
# can't reach it - never a silent drop.
#
# R11: the review-console classes below belong to /review, a route this
# test never fetches - `_running_server` here has no `runs_dir`, so /review
# always renders its "no stage-4 verdicts" placeholder with none of these
# classes on the page. Coverage for them against real markup lives in
# tests/test_analysis_review_visual_planes.py and the rest of the
# tests/test_analysis_review_*.py suite, which render review.render_body
# directly over a fixture runs_dir.
#
# RV34: "nav-pending" and "activating" are never present in server-rendered
# markup at all - _NAV_PENDING_SCRIPT adds them client-side, on click/submit,
# to a page already sitting in the browser. A curl-style fetch (what this
# test does) can never observe them; behavioural coverage for them lives in
# tests/test_analysis_rv34_loading_indicator.py, which drives a real browser.
_CSS_COVERAGE_EXEMPT = {
    "activating", "btn", "c", "cols", "dec", "deck", "discriminating",
    "evidence", "foot", "gist", "grp", "hd", "meta", "name", "nav-pending",
    "num", "opts", "panel", "port", "q", "qtab", "qtabs", "queue", "rb",
    "recheck", "region", "rh", "save", "sb", "scope", "sh",
}


def test_every_style_class_is_emitted_by_some_route_or_explicitly_exempt(tmp_path):
    web_dir = tmp_path / "2026-08-16-coverage-web"
    delta_dir = tmp_path / "2026-08-17-coverage-delta"
    shutil.copytree(FIXTURE_RUN1, web_dir)
    shutil.copytree(FIXTURE_RUN2, delta_dir)
    db_path = _db_with(
        tmp_path, FIXTURE_DIR, FIXTURE_D33_A, FIXTURE_D33_B, str(web_dir), str(delta_dir),
    )
    run_fn, _calls = _sql_and_narration_replies("SELECT 1", "Some narration.")
    srv = _running_server(db_path, run_fn=run_fn)
    try:
        _, style_body = _get(srv, "/")
        defined = _defined_classes(_style_block(style_body))

        bodies = [style_body]
        for path in (
            "/funnel", "/targets", "/targets?kind=ip", "/targets?page=99999",
            # RV31 regression, fixed here: a checked axis's "clear" link
            # (`.clear`) never rendered anywhere this sweep hit, so it read
            # as dead CSS. `mcp_state` has a checked value in this fixture
            # mix, which is what makes the link appear at all.
            "/targets?mcp_state=MCP_OPEN",
            "/runs", "/drill", "/drill?q=why&sql=SELECT+1",
        ):
            _, body = _get(srv, path)
            bodies.append(body)
        _, post_body = _post(srv, "/drill", {"q": "show me a target"})
        bodies.append(post_body)

        emitted = _emitted_classes(bodies)
        missing = defined - emitted - _CSS_COVERAGE_EXEMPT
        assert not missing, f"defined in _STYLE but never emitted anywhere: {sorted(missing)}"

        undefined = emitted - defined
        assert not undefined, f"emitted but never styled in _STYLE: {sorted(undefined)}"
    finally:
        srv.shutdown()
        srv.server_close()


# D42 acceptance criterion 3: th class="n" on every numeric column header,
# checked on the RENDERED bytes of every route that has one - not just the
# /targets "Ports" header D42's own worked example names.

def test_th_class_n_on_every_numeric_column_header_across_all_routes(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR, FIXTURE_DIR_2)
    srv = _running_server(db_path)
    try:
        _, index_body = _get(srv, "/")
        for needle in (
            '<th class="n">Seeded &amp; probed</th>', '<th class="n">MCP present</th>',
            '<th class="n">Open</th>', '<th class="n">Targets</th>',
        ):
            assert needle in index_body, needle

        _, targets_body = _get(srv, "/targets")
        assert '<th class="n">Ports</th>' in targets_body

        _, runs_body = _get(srv, "/runs")
        # The overlap matrix's own column headers are snapshot labels, not
        # static text - assert the matrix table carries at least one
        # `th class="n"` rather than naming a specific fixture label.
        matrix = re.search(r'<table class="mx">.*?</table>', runs_body, re.DOTALL).group(0)
        thead = re.search(r"<thead>(.*?)</thead>", matrix, re.DOTALL).group(1)
        assert '<th class="n">' in thead

        _, drill_body = _get(srv, "/drill")
        assert '<th class="n">Targets</th>' in drill_body
        assert '<th class="n">% of run</th>' in drill_body
    finally:
        srv.shutdown()
        srv.server_close()


# D21 - route every production page through cards.py, and wire the cards
# that were never built. Verified against the RENDERED bytes (curl of the
# live route), never a function return value - D01-D19's own defect.

def test_index_shows_what_this_census_found_with_both_narrative_cards(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        assert "What this census found" in body
        section = body.split("What this census found")[1]
        assert 'id="paas-zone-watchlist"' in section
        assert 'id="evidence-tiers"' in section
        assert section.count("<table>") >= 2
        assert section.count("<details>") >= 2
        assert section.count('<div class="caveat">') >= 1
        assert section.count('<div class="followups">') >= 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_every_route_shows_at_least_one_followup_link(tmp_path):
    # D43: `body.count("followups")` is unconditionally > 0 on every route -
    # `_STYLE` emits the literal word five times (`.followups{`, `.followups
    # .lbl{`, ...) whether or not a single followup link is rendered. Count
    # the actual div class and a real drill href instead - either is absent
    # from `_STYLE` (a CSS rule is never `class="followups"` verbatim, and
    # `_STYLE` contains no `href="/drill?` at all).
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, home = _get(srv, "/")
        assert home.count('class="followups"') > 0
        assert home.count('href="/drill?') > 0
        _, drill = _get(srv, "/drill")
        assert drill.count('class="followups"') > 0
        assert drill.count('href="/drill?') > 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_funnel_route_with_a_fixture_watch_dir_renders_the_coverage_line_on_bytes(tmp_path):
    # D43 AC5: every existing watch-related assertion calls funnel.render_body
    # directly; none of them fetch a route over real HTTP with a fixture
    # watch_dir wired into the running server the way `--watch-dir` actually
    # is in production (analysis/__main__.py -> server.make_server).
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    watch_dir = os.path.join(HERE, "fixtures", "watch")
    srv = _running_server(db_path, watch_dir=watch_dir)
    try:
        status, body = _get(srv, "/funnel")
        assert status == 200
        assert "RDAP has run on" in body
        assert re.search(r"RDAP has run on [\d,]+ of [\d,]+ names — [\d.]+%", body)
        assert "Coverage: UNKNOWN" not in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_no_colour_token_is_declared_only_inside_a_media_or_theme_block(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        css = _style_block(body)

        base_start = css.index(":root{")
        base_end = css.index("}", base_start)
        base_tokens = _token_names(css[base_start:base_end])

        media_marker = css.index('@media (prefers-color-scheme:dark)')
        media_open = css.index(":root:not(", media_marker)
        media_open = css.index("{", media_open)
        media_close = css.index("}}", media_open)
        media_tokens = _token_names(css[media_open:media_close])

        theme_marker = css.index(':root[data-theme="dark"]')
        theme_open = css.index("{", theme_marker)
        theme_close = css.index("}", theme_open)
        theme_tokens = _token_names(css[theme_open:theme_close])

        assert media_tokens, "no tokens found in the dark media-query block"
        assert theme_tokens, "no tokens found in the [data-theme=dark] block"
        assert media_tokens <= base_tokens, media_tokens - base_tokens
        assert theme_tokens <= base_tokens, theme_tokens - base_tokens
    finally:
        srv.shutdown()
        srv.server_close()


# RV02 - dashboard-review.md: base font too small, page too narrow, and
# un-classed <a> elements fall back to the browser-default blue, which fails
# contrast in both themes. All three checked against the RENDERED bytes.

def _token_value(css_text, name):
    m = re.search(r"--" + re.escape(name) + r"\s*:\s*(#[0-9a-fA-F]{3,6})", css_text)
    assert m, f"token --{name} not found"
    return m.group(1)


def _relative_luminance(hexcolor):
    hexcolor = hexcolor.lstrip("#")
    if len(hexcolor) == 3:
        hexcolor = "".join(c * 2 for c in hexcolor)
    r, g, b = (int(hexcolor[i:i + 2], 16) / 255 for i in (0, 2, 4))

    def lin(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _contrast_ratio(hex_a, hex_b):
    la, lb = _relative_luminance(hex_a), _relative_luminance(hex_b)
    lighter, darker = max(la, lb), min(la, lb)
    return (lighter + 0.05) / (darker + 0.05)


def test_global_anchor_rule_colours_every_link_in_both_themes(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        css = _style_block(body)
        assert re.search(r"(?<![.\w])a\s*\{[^}]*color\s*:\s*var\(--accent\)", css), (
            "no global `a{color:var(--accent)}` rule - an un-classed anchor "
            "would fall back to the browser default"
        )
        # the existing per-context anchor rules must still be there too.
        assert ".followups a{" in css
        assert ".pager a{" in css
    finally:
        srv.shutdown()
        srv.server_close()


def test_link_contrast_clears_wcag_aa_in_both_themes(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        css = _style_block(body)

        light_start = css.index(":root{")
        light_end = css.index("}", light_start)
        light_block = css[light_start:light_end]
        light_ratio = _contrast_ratio(
            _token_value(light_block, "accent"), _token_value(light_block, "bg")
        )

        dark_marker = css.index(':root[data-theme="dark"]')
        dark_start = css.index("{", dark_marker)
        dark_end = css.index("}", dark_start)
        dark_block = css[dark_start:dark_end]
        dark_ratio = _contrast_ratio(
            _token_value(dark_block, "accent"), _token_value(dark_block, "bg")
        )

        assert light_ratio >= 4.5, light_ratio
        assert dark_ratio >= 4.5, dark_ratio
    finally:
        srv.shutdown()
        srv.server_close()


def test_base_font_is_16px_and_prose_keeps_its_ch_measure(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/")
        css = _style_block(body)

        body_start = css.index("body{")
        body_end = css.index("}", body_start)
        assert re.search(r"font\s*:\s*16px/", css[body_start:body_end])

        assert re.search(r"\.wrap\{max-width:\d+px", css)
        assert re.search(r"\.card \.means\{[^}]*max-width:74ch", css)
        assert re.search(r"\.narr\{[^}]*max-width:74ch", css)
    finally:
        srv.shutdown()
        srv.server_close()


# D27 - the chat did not run: no POST handler, a form with no method, a
# permanently empty log. These tests drive a real POST against a real
# route, with an injected fake LLM - never the real `claude` binary.

def _sql_and_narration_replies(sql, narration, not_checked=None):
    sql_reply = _envelope(json.dumps({"sql": sql}))
    narr_reply = _envelope(json.dumps({"narration": narration, "not_checked": not_checked}))
    return _fake_llm([sql_reply, narr_reply])


def test_post_to_drill_renders_sql_rows_and_narration_into_chat_log(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    run_fn, calls = _sql_and_narration_replies(
        "SELECT target_id FROM state ORDER BY target_id LIMIT 2", "Two targets, as asked.",
    )
    srv = _running_server(db_path, run_fn=run_fn)
    try:
        status, body = _post(srv, "/drill", {"q": "show me two targets"})
        assert status == 200
        assert len(calls) == 2  # both the sql-writing and narration calls landed
        log_section = body.split('id="chat-log"', 1)[1]
        assert "Ran SQL" in log_section
        assert "Rows" in log_section
        assert "Two targets, as asked." in log_section
        assert log_section.index("Ran SQL") < log_section.index("Rows") < log_section.index("Two targets, as asked.")
    finally:
        srv.shutdown()
        srv.server_close()


def test_post_to_drill_form_has_method_post(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill")
        assert 'method="post"' in body
        assert 'action="/drill"' in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_head_note_and_body_wrapper_match_the_mockups_chat_shape(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill")
        assert '<div class="chat">' in body
        assert 'class="head"' in body
        assert "rows shown before" in body
        assert "read this repo" in body
        assert 'class="body" id="chat-log"' in body
        assert 'class="note"' in body
        assert "may not issue a verdict on dark-state" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_1000_row_result_over_http_does_not_hang_or_500_and_reports_the_cap(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    big_query = (
        "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x<1000) "
        "SELECT x FROM cnt"
    )
    run_fn, calls = _sql_and_narration_replies(big_query, "A thousand rows.")
    srv = _running_server(db_path, run_fn=run_fn)
    try:
        status, body = _post(srv, "/drill", {"q": "give me lots of rows"})
        assert status == 200
        assert len(calls) == 2
        assert "sent to the model as evidence" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_missing_claude_binary_over_http_renders_a_named_failure_not_a_500(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)

    def fn(argv, **kwargs):
        raise FileNotFoundError("claude: command not found")

    srv = _running_server(db_path, run_fn=fn)
    try:
        status, body = _post(srv, "/drill", {"q": "anything"})
        assert status == 200
        assert "claude" in body.lower()
    finally:
        srv.shutdown()
        srv.server_close()


def test_unparseable_reply_over_http_does_not_promote_prose_to_narration(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    run_fn, _calls = _fake_llm([_envelope("I refuse to answer that.")])
    srv = _running_server(db_path, run_fn=run_fn)
    try:
        status, body = _post(srv, "/drill", {"q": "anything"})
        assert status == 200
        log_section = body.split('id="chat-log"', 1)[1]
        assert "I refuse to answer that." in log_section
        assert log_section.index("Unparseable reply") < log_section.index('class="narr"')
    finally:
        srv.shutdown()
        srv.server_close()


def test_following_a_followup_link_and_posting_keeps_sql_context_and_snapshot(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR, FIXTURE_DIR_2)
    run_fn, _calls = _sql_and_narration_replies("SELECT 1", "ok")
    srv = _running_server(db_path, run_fn=run_fn)
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        snapshots = sorted(r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM seed"))
        conn.close()
        older_snapshot = snapshots[0]

        question = "Why are PaaS tenants so common here?"
        sql_context = "SELECT domain_class, count(*) FROM inventory GROUP BY domain_class"
        query = urlencode({"q": question, "sql": sql_context, "snapshot": older_snapshot})
        _, drill_body = _get(srv, f"/drill?{query}")

        # The hidden sql/snapshot inputs must be INSIDE the <form> to be
        # submitted at all - assert containment, not just presence anywhere
        # on the page.
        form_start = drill_body.index('<form class="ask"')
        form_end = drill_body.index("</form>", form_start)
        form_html = drill_body[form_start:form_end]
        assert 'name="sql"' in form_html
        assert 'name="snapshot"' in form_html
        assert html.escape(older_snapshot) in form_html

        status, post_body = _post(
            srv, "/drill", {"q": question, "sql": sql_context, "snapshot": older_snapshot},
        )
        assert status == 200
        assert f'>{html.escape(older_snapshot)} ' in post_body or older_snapshot in post_body.split("<h2>")[1]
    finally:
        srv.shutdown()
        srv.server_close()


# D30: the server must never let the /targets range filter default to the
# wall clock - the census is frozen, so `now` must always be resolved from
# the data itself and passed through explicitly at the production call site.

def test_targets_route_passes_an_explicit_non_none_census_relative_now(tmp_path, monkeypatch):
    from analysis import targets as targets_module

    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        captured = {}
        real_render_body = targets_module.render_body

        def _spy(conn, query_string, page_size=targets_module.DEFAULT_PAGE_SIZE, now=None):
            captured["now"] = now
            return real_render_body(conn, query_string, page_size=page_size, now=now)

        monkeypatch.setattr(server.targets, "render_body", _spy)
        status, _ = _get(srv, "/targets")
        assert status == 200
        assert captured["now"] is not None
        # Matches this fixture's own latest observation, never today's real
        # wall-clock date (which is years past every date in the fixture).
        assert captured["now"] == targets_module.census_now(
            server.load_readonly_connection(db_path)
        )
    finally:
        srv.shutdown()
        srv.server_close()


# D34: "each D01-D19 story passed while the page served none of its output,
# because each criterion was checked against what a function returned." The
# tests below hit the live HTTP route (never render_body/render_runs_body
# directly) and pin structural counts - h2/h3 headings, tables, followup
# links, composition strips, and that every table with a partition (a
# `PartitionSpec`, per cards.py) actually rendered a `<tfoot>`. A card, a
# table or a followup link silently disappearing from a route drops one of
# these numbers, which is exactly the failure this test class exists to
# catch and the correctness-only D33/D08/etc. tests above do not.
FIXTURE_D33_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d33_a")
FIXTURE_D33_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d33_b")


def _counts(body):
    return {
        "h2": body.count("<h2"),
        "h3": body.count("<h3"),
        "table": body.count("<table"),
        "tfoot": body.count("<tfoot"),
        "followups": body.count('class="followups"'),
        "followup_links": body.count('href="/drill?'),
        # D38: this key used to count 'class="legend"', which is the swatch
        # list beside the bar, not the bar itself - renamed to count the
        # actual '<div class="strip">' the criterion is about, plus a
        # separate chip count (the per-run colour swatches inside the
        # legend, '<em style="background:var(--...">').
        "strips": body.count('class="strip"'),
        "chips": body.count('<em style="background:var(--'),
        "cards": body.count('class="card"'),
    }


def test_rendered_bytes_regression_funnel_and_targets_and_drill(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_DIR, FIXTURE_DIR_2)
    srv = _running_server(db_path)
    try:
        status, funnel_body = _get(srv, "/funnel")
        assert status == 200
        assert _counts(funnel_body) == {
            # D53: mockup.html carries exactly ONE composition strip, on the
            # seed rung - D36's "one strip under every stage" reused the same
            # whole-union bar under each rung's own, differently-scoped
            # number, which reads as a decomposition of a total it doesn't
            # partition. Now 1 strip with 2 chips (one per loaded run's
            # legend swatch), not 5 strips with 10 chips.
            # D45: the PaaS-zone card now offers up to three follow-up
            # questions (mirroring the mockup's own three) instead of one.
            # D48: the PaaS-zone card gained its own tfoot (an external-total
            # partition over the watchlist's MCP-present-name count, so a
            # future scope change fails loudly instead of silently) -
            # "tfoot" goes from 1 (evidence-tier card only) to 2.
            # RV06: the funnel page gained one new card - the "how to read
            # this page" methodology block, rendered ahead of the stage
            # list via cards.render_raw_card - so "h3" and "cards" each went
            # up by exactly one (2->3, 3->4).
            # RV19: a second PaaS-zone card (the per-source breakdown,
            # distinct from the per-arm one) - one more <h3>, <table> and
            # card, no tfoot (it's an overlapping-sets table, never a
            # partition) and no followups.
            # RV29: the how-to-read card is deleted outright (a funnel that
            # needs a preamble has failed) - undoing RV06's bump: "h3" and
            # "cards" each go back down by exactly one (4->3, 5->4). Every
            # other count is unaffected - the methodology text it used to
            # hold moved inline (as <p class="gloss">, not a new <h3>/card).
            "h2": 2, "h3": 3, "table": 3, "tfoot": 2, "followups": 2,
            "followup_links": 3, "strips": 1, "chips": 2, "cards": 4,
        }
        # "/" is the funnel screen's own default route (_ROUTES), byte-for-byte.
        assert _get(srv, "/")[1] == funnel_body

        status, targets_body = _get(srv, "/targets")
        assert status == 200
        # D43: this was pinned at "followups": 0 - a frozen artefact of D21's
        # criterion never actually being met on this route, not a real
        # property of the page. /targets now carries one real follow-up
        # (the IP-keyed-rows question beside its own summary card), so the
        # zero is unpinned to the real count rather than re-frozen.
        assert _counts(targets_body) == {
            "h2": 1, "h3": 0, "table": 1, "tfoot": 0, "followups": 1,
            "followup_links": 1, "strips": 0, "chips": 0, "cards": 0,
        }

        status, drill_body = _get(srv, "/drill")
        assert status == 200
        # The drilldown's own state-partition card is the one place this
        # fixture combination exercises cards.PartitionSpec's tfoot.
        # D45: the drill state card now offers a second follow-up question
        # (which sources contributed most, alongside "why does X dominate").
        assert _counts(drill_body) == {
            "h2": 1, "h3": 1, "table": 1, "tfoot": 1, "followups": 1,
            "followup_links": 2, "strips": 0, "chips": 0, "cards": 1,
        }
    finally:
        srv.shutdown()
        srv.server_close()


def test_rendered_bytes_regression_runs_with_retraction_and_disagreement(tmp_path):
    db_path = _db_with(tmp_path, FIXTURE_D33_A, FIXTURE_D33_B)
    srv = _running_server(db_path)
    try:
        status, body = _get(srv, "/runs")
        assert status == 200
        # D43: this was pinned at "followups": 0, same defect as /targets
        # above - /runs now carries one real follow-up (the overlap card's
        # own "which targets are shared" question).
        # D45: this pair now also shares a target at the `state` grain with
        # no matching `seed` row, so `snapshot_pairs_with_shared_targets`
        # (switched from `seed` to `state`) finds it and renders a zero-diff
        # card naming the finding rather than skipping the pair silently -
        # one more <h3>/card than before.
        # D46: every run reference on /runs now links to that run's own
        # drilldown - the matrix's header cells, row headers and diagonal
        # cells, the per-run funnel headings, the retraction card's heading
        # and verdict-cell snapshot labels, and the disagreement card's row
        # snapshot cells, alongside the one real followup link this fixture
        # already carried. 18 verified by hand against the live route's own
        # bytes (printed, each a real /drill?snapshot=<loaded run> or the
        # pre-existing followup) - not a coincidental count match. This
        # fixture's verdicts carry no checked_at at all, so both verdict
        # cells in the retraction row hit the "when" fallback - which used
        # to print the bare, unlinked snapshot name (VERIFIED_FAIL) and now
        # links it too, +2 over the 16 pinned before that fix.
        assert _counts(body) == {
            "h2": 1, "h3": 5, "table": 3, "tfoot": 0, "followups": 1,
            "followup_links": 18, "strips": 0, "chips": 0, "cards": 5,
        }
        # The two cards this fixture pair exists to exercise (D33) - proof
        # this is the live route's bytes, not a coincidental count match.
        # D46: both snapshot names in the heading are now links to their own
        # drilldown, so the plain-text substring check tolerates the anchor
        # tag between them the same way the matrix-label test does.
        assert re.search(
            r"retracted between (?:<a[^>]*>)?analysis_snapshot_d33_a(?:</a>)? and "
            r"(?:<a[^>]*>)?analysis_snapshot_d33_b(?:</a>)?",
            body,
        )
        assert "disagreeing verdicts within a single snapshot" in body
    finally:
        srv.shutdown()
        srv.server_close()


def test_composition_and_runs_screens_agree_on_the_dedup_contribution_over_http(tmp_path):
    # D38 round 3: VERIFIED_FAIL found the previous fix's own regression test
    # vacuous - it only proved equality on fixtures with no cross-run
    # overlap, and on the real census (which does overlap) the funnel's
    # composition strip and /runs' per-run total provably differ on 3 of 4
    # runs. That gap is real and cannot be closed by making the two screens
    # print the SAME number for `state` (a run's own raw probe count) - a
    # run that loses a shared target to a later observation elsewhere
    # legitimately probed more than it contributed to the deduplicated
    # union. What CAN be made to agree, over real HTTP bytes, on a fixture
    # pair engineered to overlap: each run's contribution to the
    # deduplicated union, which /runs now prints beside its own raw count
    # (runs.dedup_contribution reuses funnel.composition's own query rather
    # than restating it, so the two numbers are identical by construction).
    db_path = _db_with(tmp_path, FIXTURE_RUN1, FIXTURE_RUN2)
    srv = _running_server(db_path)
    try:
        _, funnel_body = _get(srv, "/funnel")
        _, runs_body = _get(srv, "/runs")
        # Both COMPOSITION_SQL and RUN_LIST_SQL order by snapshot ascending,
        # so the legend's per-run figures and /runs' per-run headings are in
        # the SAME order - matched positionally rather than by label, since
        # this fixture pair's snapshot ids collapse to an identical
        # short_run_label ("sis_s host" for both), which is itself a fact
        # worth a comment: the composition legend can't disambiguate them by
        # label alone either, only by position/colour.
        # D36: the identical composition strip+legend renders under all 5
        # funnel stages, so the legend's own per-run figures repeat 5 times
        # over the page - the first occurrence is enough to compare.
        legend_counts = re.findall(
            r'<em style="background:var\(--\w+\)"></em>[^<]+? ([\d,]+)</span>',
            funnel_body,
        )[:2]
        # D46: the snapshot name inside <h4> is now wrapped in its own
        # /drill link (every run reference on /runs is a working link to
        # that run's drilldown) - `(?:<a[^>]*>)?...(?:</a>)?` tolerates the
        # wrapper without caring whether it's there.
        dedup_counts = re.findall(
            r'<h4>(?:<a[^>]*>)?[\w.\-]+(?:</a>)? <span class="n">.*?&middot;\s*([\d,]+)\s*in the deduplicated union',
            runs_body,
        )
        assert dedup_counts  # non-empty: the equality below isn't vacuous
        assert len(legend_counts) == len(dedup_counts) == 2
        assert legend_counts == dedup_counts
        # And this pair really does overlap: analysis_snapshot_3's own raw
        # `state` count (4) is NOT the number that matched above (3) -
        # proving the comparison isn't vacuous in the other direction either
        # (equal only because both sides happened to be the same query with
        # nothing to disagree about). The page says so explicitly.
        assert (
            "4 targets &middot; 3 in the deduplicated union "
            "(1 lost to a later observation elsewhere — see /funnel)"
        ) in runs_body
    finally:
        srv.shutdown()
        srv.server_close()


def _tfoot_alignment(table_html):
    """For one <table>...</table> block carrying both a thead and a tfoot,
    return (headers, total_column_index) - the index derived purely from
    the tfoot's own leading colspan (label spans columns [0, colspan), so
    the total cell starts at column index `colspan`), never from where the
    partition column happens to sit in the source. D39: the previous
    renderer always put the total under the LAST header regardless of this
    index."""
    # D42: a numeric header now carries `class="n"` (the th.n counterpart to
    # the td.n numeric cells this table already had) - the header regex must
    # tolerate that attribute rather than only matching a bare `<th>`.
    headers = re.findall(
        r'<th(?:\s+class="[^"]*")?>(.*?)</th>',
        re.search(r"<thead>(.*?)</thead>", table_html, re.DOTALL).group(1),
    )
    tfoot = re.search(r"<tfoot>.*?</tfoot>", table_html, re.DOTALL).group(0)
    cells = re.findall(r'<td(?:\s+colspan="(\d+)")?(?:\s+class="[^"]*")?>(.*?)</td>', tfoot, re.DOTALL)
    label_colspan = int(cells[0][0] or 1)
    return headers, label_colspan


def test_drill_tfoot_total_lands_under_targets_not_the_last_column(tmp_path):
    # D39: mockup.html:464 puts the drilldown's state-partition total in the
    # "Targets" column (index 1 of State/Targets/% of run), with an empty
    # trailing cell under "% of run" - not in the last column, which is what
    # the pre-fix renderer always did.
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/drill")
        table = re.search(r"<table>.*?</table>", body, re.DOTALL).group(0)
        headers, total_index = _tfoot_alignment(table)
        assert headers[total_index] == "Targets"
        assert total_index != len(headers) - 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_every_partitioning_table_across_all_routes_aligns_total_under_its_header(tmp_path):
    # D39 acceptance criterion 3: check every partitioning table on every
    # route, not only /drill. This fixture pair renders a tfoot on both
    # /funnel (the evidence-tier card AND, since D48, the PaaS-zone card)
    # and /drill (the state card).
    #
    # D39's real invariant is ALIGNMENT: the total lands under the header
    # the tfoot's own colspan says it should, never the last column by
    # default (that was the actual pre-fix bug). This test originally also
    # asserted the aligned header's literal text was "Targets" - true of
    # both tables that existed at the time, but that was a coincidence of
    # those two cards' column names, not a real site-wide vocabulary rule.
    # D48 added a third partitioned table whose summed column is a
    # DISTINCT-host name count, correctly headered "MCP present" rather
    # than "Targets" (calling it "Targets" would repeat the exact grain
    # defect D48 fixes) - so the literal-text check is widened to the set
    # of column names this app actually uses for a partitioned total,
    # while the alignment assertion below (`total_index != len(headers) -
    # 1` at each specific site) still catches the original defect.
    _ACCEPTABLE_PARTITION_TOTAL_HEADERS = {"targets", "mcp present"}
    db_path = _db_with(tmp_path, FIXTURE_DIR, FIXTURE_DIR_2)
    srv = _running_server(db_path)
    try:
        checked = 0
        for path in ("/", "/funnel", "/targets", "/runs", "/drill"):
            _, body = _get(srv, path)
            for table in re.findall(r"<table>.*?</table>", body, re.DOTALL):
                if "<thead" not in table or "<tfoot" not in table:
                    continue
                headers, total_index = _tfoot_alignment(table)
                assert headers[total_index].strip().lower() in _ACCEPTABLE_PARTITION_TOTAL_HEADERS, (path, table)
                checked += 1
        assert checked >= 2  # non-vacuous: /funnel and /drill each contribute one
    finally:
        srv.shutdown()
        srv.server_close()


def test_funnel_and_runs_probe_targets_figures_name_their_grain_and_reconcile(tmp_path):
    # D40: the funnel's header prints "probe targets" over `inventory`
    # (which requires a matching seed row) while /runs' overlap card counts
    # a wider grain (every (host,port) any run actually probed, seed or
    # not). Neither page named its own grain, and nothing reconciled the
    # gap - this fixture pair makes the two figures GENUINELY differ (one
    # seed-less target repeated across two runs, one seen once), so the
    # comparison below isn't vacuous.
    db_path = _db_with(tmp_path, FIXTURE_D40_A, FIXTURE_D40_B)
    srv = _running_server(db_path)
    try:
        _, funnel_body = _get(srv, "/funnel")
        _, runs_body = _get(srv, "/runs")

        # Both pages name their own grain in words, not just a number.
        assert "inventory" in funnel_body and "matching" in funnel_body
        assert "<code>state</code> grain" in runs_body

        gloss_match = re.search(
            r"loaded run actually probed, ([\d,]+) in total.{0,40}?"
            r"([\d,]+) more than here",
            funnel_body,
        )
        assert gloss_match, "funnel gloss did not name the reconciled state-grain total"
        state_distinct_on_funnel = int(gloss_match.group(1).replace(",", ""))
        gap_on_funnel = int(gloss_match.group(2).replace(",", ""))

        overlap_match = re.search(r"Only [\d,]+ of ([\d,]+) targets", runs_body)
        assert overlap_match, "/runs overlap header not found"
        state_distinct_on_runs = int(overlap_match.group(1).replace(",", ""))

        # The gap is real (not the vacuous zero every OTHER fixture pair in
        # this file would give) and the two pages agree on its size.
        assert gap_on_funnel == 2
        assert state_distinct_on_funnel == state_distinct_on_runs
    finally:
        srv.shutdown()
        srv.server_close()


def test_seedless_caveat_names_the_upstream_defect_with_examples_not_a_redirect(tmp_path):
    # D40: this caveat used to assert "a redirect's final host/path,
    # discovered mid-probe" for EVERY seed-less row - a plausible-sounding
    # mechanism the data does not support. It must now name the actual
    # upstream capture defect (host+path glued with no separator) with its
    # own example, leave the genuinely unexplained row unexplained rather
    # than folding it into the same story, and state both the per-
    # observation total (3) and the distinct (host,port) count (2) with
    # what each counts.
    db_path = _db_with(tmp_path, FIXTURE_D40_A, FIXTURE_D40_B)
    srv = _running_server(db_path)
    try:
        _, body = _get(srv, "/runs")

        for retracted_phrase in (
            "discovered mid-probe", "redirect's final host", "seed export never listed",
        ):
            assert retracted_phrase not in body

        assert "fixturehost.examplemcp:443" in body  # the corrupted example
        assert "d40-unexplained.example:443" in body  # the unexplained one
        assert "upstream capture defect" in body
        assert "cause not established" in body
        assert "NXDOMAIN" in body

        # 3 (per-observation, D23's own grain) and 2 (distinct host:port
        # pairs) both appear, each with what it counts.
        assert re.search(r"\b3\b.{0,40}?no matching <code>seed</code> row", body)
        assert re.search(r"\(2 distinct host:port pairs", body)
    finally:
        srv.shutdown()
        srv.server_close()


def test_no_test_spawns_the_claude_binary():
    # Mirrors test_analysis_chat.py's own guard: every run_fn passed to a
    # server test here is a plain in-process callable, never subprocess
    # pointed at a real executable.
    import ast
    import pathlib

    tree = ast.parse(pathlib.Path(__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            # `import subprocess` alone was checked before; `from subprocess
            # import run` walks past an ast.Import-only scan untouched.
            imported.add(node.module.split(".")[0])
    assert "subprocess" not in imported


def test_unchanged_get_is_served_without_touching_the_database(tmp_path):
    """Rendering `/` costs ~5s of CPU in 26 aggregate queries over the real
    census, so a browser reload of a frozen census must not pay it twice.
    Proven by sabotage rather than by timing: once the page is cached, the
    server's connection accessor is replaced with one that raises, so a
    second identical GET can only succeed if no query ran at all."""
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path, snapshots_root=str(tmp_path))
    try:
        status, first = _get(srv, "/")
        assert status == 200

        sabotaged = []

        def explode():
            sabotaged.append(1)
            raise AssertionError("cached GET must not query the database")

        srv.get_conn = explode
        status, second = _get(srv, "/")
        assert (status, second) == (200, first)
        assert sabotaged == []

        # A different query string is a different page, not a cache hit.
        assert _get(srv, "/targets")[0] == 500
        assert sabotaged == [1]

        # ...and a rewritten DB invalidates: the stamp changes, so the
        # once-cached `/` is re-rendered (and here hits the sabotage).
        os.utime(db_path, (time.time() + 5, time.time() + 5))
        assert _get(srv, "/")[0] == 500
        assert sabotaged == [1, 1]
    finally:
        srv.shutdown()
        srv.server_close()


def test_absent_watch_dir_does_not_disable_the_page_cache(tmp_path):
    """A configured watch dir that does not exist is an ordinary state (the
    funnel renders a reason for it), and it is the CLI default. Stamping it
    as unstampable silently turned the cache off for every real run."""
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path, watch_dir=str(tmp_path / "no-such-watch-dir"))
    try:
        assert srv.cache_key("/") is not None
        assert _get(srv, "/")[0] == 200

        def explode():
            raise AssertionError("cached GET must not query the database")

        srv.get_conn = explode
        assert _get(srv, "/")[0] == 200
    finally:
        srv.shutdown()
        srv.server_close()
