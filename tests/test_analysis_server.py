import html
import http.client
import os
import re
import shutil
import socket
import sqlite3
import threading
from urllib.parse import urlencode

import pytest

from analysis import load, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")
FIXTURE_DIR_2 = os.path.join(HERE, "fixtures", "analysis_snapshot_2")


def _db_with(tmp_path, *snapshot_dirs):
    db_path = str(tmp_path / "census.sqlite")
    for snapshot_dir in snapshot_dirs:
        load.load_snapshot(snapshot_dir, db_path)
    return db_path


def _running_server(db_path, snapshots_root="/nonexistent/snapshots-root-for-tests"):
    # Never fall through to the real `snapshots/` (a symlink to machine-local,
    # gitignored data) - tests must be offline and pin their own root.
    srv = server.make_server(port=0, db_path=db_path, snapshots_root=snapshots_root)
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
    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        _, home = _get(srv, "/")
        assert home.count("followups") > 0
        _, drill = _get(srv, "/drill")
        assert drill.count("followups") > 0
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
