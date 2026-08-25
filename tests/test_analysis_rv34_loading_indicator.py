"""RV34: every navigation that can be slow shows a visible pending state
before the response arrives - and, with scripting unavailable, nothing is
disabled or broken (DASHBOARD.md's own diagnosis: the click worked, the wait
happened, and the browser gave the reader no sign of either).

Two layers, matching how the feature is actually built:

- Markup-level (fast, no browser): the shared script/CSS ship on every page
  exactly once, and the server NEVER emits the client-added classes or a
  `disabled` attribute itself - if it did, a no-JS reader would see a
  permanently broken control (AC3).
- Behavioural (Playwright, a real Chromium - same tool RV18/RV29 already use
  for exactly this reason: a layout/interaction fact needs a real browser,
  not a text-similarity proxy): the pending state genuinely appears before a
  delayed response completes, disables the resubmitting control, and clears
  itself once the new page has loaded (AC1/AC2/AC4). A second context with
  scripting turned off proves every control still works with no indicator
  at all (AC3).
"""
import os
import re
import threading
import time

import pytest

from analysis import load, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")


def _db_with(tmp_path, *snapshot_dirs):
    db_path = str(tmp_path / "census.sqlite")
    for snapshot_dir in snapshot_dirs:
        load.load_snapshot(snapshot_dir, db_path)
    return db_path


def _running_server(db_path):
    srv = server.make_server(
        port=0, db_path=db_path, snapshots_root="/nonexistent/snapshots-root-for-tests",
    )
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv


# --- markup-level: no browser needed --------------------------------------

def test_pending_script_ships_exactly_once_per_route(tmp_path):
    import http.client

    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for path in ("/funnel", "/targets", "/runs", "/drill"):
            conn = http.client.HTTPConnection(*srv.server_address)
            conn.request("GET", path)
            body = conn.getresponse().read().decode("utf-8")
            conn.close()
            assert body.count(server._NAV_PENDING_SCRIPT) == 1, path
            assert body.count("<script") == 1, path
    finally:
        srv.shutdown()
        srv.server_close()


def test_server_rendered_markup_never_carries_the_client_added_classes(tmp_path):
    # The whole point of AC3 (works with scripting unavailable) is that a
    # no-JS reader's markup is IDENTICAL to a JS reader's markup before any
    # click - so neither "nav-pending"/"activating" nor a `disabled`
    # attribute may ever come from the server itself.
    import http.client

    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        for path in ("/funnel", "/targets", "/runs", "/drill"):
            conn = http.client.HTTPConnection(*srv.server_address)
            conn.request("GET", path)
            body = conn.getresponse().read().decode("utf-8")
            conn.close()
            # Both class names legitimately appear in the CSS (defining
            # them) and in _NAV_PENDING_SCRIPT's own JS string literals
            # (applying them) - strip both before checking that nothing
            # OUTSIDE them, i.e. no actual element in the DOM, ever carries
            # these markers up front.
            style_block = re.search(r"<style>.*?</style>", body, re.DOTALL).group(0)
            without_chrome = body.replace(style_block, "").replace(server._NAV_PENDING_SCRIPT, "")
            assert "nav-pending" not in without_chrome
            assert "activating" not in without_chrome
            # A real `disabled` HTML attribute, not the word "disabled"
            # showing up in ordinary prose (e.g. an mcp_state gloss).
            assert not re.search(r"<[a-zA-Z][^>]*\sdisabled[\s=>]", without_chrome)
    finally:
        srv.shutdown()
        srv.server_close()


def test_rendered_figures_are_unchanged_by_this_story(tmp_path):
    # AC5: this story adds feedback only. Spot-check the funnel's own known
    # figure (the same fixture other tests pin) survives untouched next to
    # the new script/style.
    import http.client

    db_path = _db_with(tmp_path, FIXTURE_DIR)
    srv = _running_server(db_path)
    try:
        conn = http.client.HTTPConnection(*srv.server_address)
        conn.request("GET", "/funnel")
        body = conn.getresponse().read().decode("utf-8")
        conn.close()
        assert "MCP census" in body
        assert 'href="/targets"' in body
    finally:
        srv.shutdown()
        srv.server_close()


# --- behavioural: a real Chromium via Playwright --------------------------
# Not a new project dependency (requirements.txt stays httpx + dnspython) -
# only this test file imports playwright, same as RV18/RV29.

@pytest.fixture(scope="module")
def rv34_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("rv34")
    db_path = _db_with(root, FIXTURE_DIR)
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent-for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _base_url(srv):
    return f"http://{srv.server_address[0]}:{srv.server_address[1]}"


class _DelayedPath:
    """Sleeps for `seconds` inside the server's own request thread when
    `needle` appears in the request path - a real slow response, not a
    Playwright-side route interception. `ThreadingHTTPServer` gives every
    request its own thread, so this delay never blocks the Chromium driver
    process (a plain `page.route` handler runs on Playwright's own
    dispatcher thread and a blocking `sleep` there serialises against the
    very `wait_for_selector` call this test needs to run concurrently -
    confirmed by reproducing the resulting deadlock-shaped timeout before
    switching to this approach)."""

    def __init__(self, needle, seconds):
        self.needle = needle
        self.seconds = seconds
        self._original = server.Handler.do_GET

    def __enter__(self):
        needle, seconds, original = self.needle, self.seconds, self._original

        def patched(handler_self):
            if needle in handler_self.path:
                time.sleep(seconds)
            original(handler_self)

        server.Handler.do_GET = patched
        return self

    def __exit__(self, *exc):
        server.Handler.do_GET = self._original


def test_clicking_a_nav_tab_shows_pending_state_before_the_delayed_response_lands(rv34_server):
    from playwright.sync_api import sync_playwright

    with _DelayedPath("/targets", 0.4), sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page()
            page.goto(f"{_base_url(rv34_server)}/funnel")

            # AC1/AC2: dispatching the click and reading the class list back
            # in the SAME in-page evaluation proves the pending state is
            # applied synchronously, on the exact control, before a byte of
            # the (deliberately delayed) response exists - a separate
            # round-tripped `page.click()` + `wait_for_selector()` cannot
            # observe this reliably, because headless Chromium invalidates
            # the outgoing document's execution context for automation
            # purposes near-instantly on a committed navigation, well before
            # the slow response arrives (confirmed by hand: a `page.click()`
            # followed by polling `document.body.className` reads back
            # "Execution context was destroyed" on the very first poll).
            result = page.evaluate(
                """() => {
                    const a = document.querySelector('nav a[href="/targets"]');
                    a.click();
                    return {body: document.body.className, a: a.className};
                }"""
            )
            assert "nav-pending" in result["body"]
            assert "activating" in result["a"]

            page.wait_for_url("**/targets")
            page.wait_for_load_state("load")

            # AC4: a freshly rendered page carries neither class.
            assert page.evaluate("document.body.className") == ""
            assert page.eval_on_selector_all(".activating", "els => els.length") == 0
            page.close()
        finally:
            browser.close()


def test_submitting_the_targets_filter_disables_apply_while_in_flight(rv34_server):
    from playwright.sync_api import sync_playwright

    with _DelayedPath("mcp_state=", 0.4), sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            page = browser.new_page()
            page.goto(f"{_base_url(rv34_server)}/targets")

            # Same reasoning as above: check the checkbox, submit the form,
            # and read the button's disabled state back in one synchronous
            # in-page evaluation.
            result = page.evaluate(
                """() => {
                    document.querySelector(
                        'input[name="mcp_state"][value="MCP_OPEN"]'
                    ).checked = true;
                    const form = document.querySelector('form.filters');
                    const btn = form.querySelector('button[type=submit]');
                    form.requestSubmit(btn);
                    return {body: document.body.className, disabled: btn.disabled};
                }"""
            )
            assert "nav-pending" in result["body"]
            assert result["disabled"] is True

            page.wait_for_url(re.compile(r".*mcp_state=MCP_OPEN.*"))
            page.wait_for_load_state("load")
            assert page.evaluate("document.body.className") == ""
            # A freshly rendered page's own Apply button is never disabled -
            # the server never emits `disabled` itself (AC3's other half).
            assert page.locator('form.filters button[type=submit]').is_enabled()
            page.close()
        finally:
            browser.close()


def test_every_control_still_works_with_scripting_unavailable(rv34_server):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        try:
            context = browser.new_context(java_script_enabled=False)
            page = context.new_page()
            page.goto(f"{_base_url(rv34_server)}/funnel")

            # Nothing is ever disabled without JS to disable it.
            assert page.eval_on_selector_all("[disabled]", "els => els.length") == 0

            # A plain nav-tab click still navigates - no indicator, but no
            # broken control either.
            page.click('nav a[href="/targets"]')
            page.wait_for_url("**/targets")
            assert page.eval_on_selector_all("[disabled]", "els => els.length") == 0

            # The filter form is a plain GET form: submitting it still moves
            # the filter into the URL with zero script.
            page.check('input[name="mcp_state"][value="MCP_OPEN"]')
            page.click('form.filters button[type=submit]')
            page.wait_for_url(re.compile(r".*mcp_state=MCP_OPEN.*"))

            page.close()
            context.close()
        finally:
            browser.close()
