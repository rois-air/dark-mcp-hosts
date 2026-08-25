"""RV18 spike measurement harness - throwaway, not part of the shipped
dashboard. Loads each candidate client in a real Chromium (via Playwright)
and records, per candidate:

  1. find-in-page proxy: is the marker string present as real DOM text?
     Headless Chrome has no browser chrome at all, so no automation tool
     (Playwright/Puppeteer/Selenium) can drive the real Ctrl-F find bar in
     ANY browser context - this is a fundamental limit of browser
     automation, not of this harness. Chrome's Ctrl-F walks rendered DOM
     text nodes, so "is the string present in document.body.innerText /
     reachable via a DOM text locator" is the direct mechanism find-in-page
     itself relies on, checked two independent ways.
  2. select-and-copy: a real double-click/select-all + Ctrl+C at the
     on-screen position of each target block, reading back the ACTUAL OS
     clipboard (not window.getSelection(), which Flutter's reimplemented
     selection does not populate).
  3. keyboard navigation: repeated real Tab keypresses, recording what
     document.activeElement becomes at each step.

Prints one JSON object per candidate to stdout.
"""
import json
import sys

from playwright.sync_api import sync_playwright

CANDIDATES = {
    "dom_vanilla_js": "http://127.0.0.1:8878/dom_client/index.html",
    "flutter_web_canvaskit": "http://127.0.0.1:8878/flutter_app/build/web/index.html",
}

MARKER = "ZX91FINDMEMARKER"
HEADERS_MARKER = "ZX91HEADERSMARKER"
SQL_NEEDLE = "expand for the full partition"
HOSTNAME_TOKEN = "mcp.example.org"


def _select_all_copy_at(page, x, y):
    page.mouse.dblclick(x, y)
    page.keyboard.press("Control+a")
    page.keyboard.press("Control+c")
    page.wait_for_timeout(150)
    try:
        return page.evaluate("navigator.clipboard.readText()")
    except Exception as exc:
        return f"error: {exc}"


def measure(page, url):
    result = {"url": url}
    page.goto(url)
    page.wait_for_timeout(8000)  # Flutter's engine + CanvasKit wasm boot / DOM app fetch

    # 1. find-in-page proxy - two independent DOM-level checks.
    inner_text = page.evaluate("document.body.innerText")
    result["marker_in_dom_innertext"] = MARKER in inner_text
    result["sql_needle_in_dom_innertext"] = SQL_NEEDLE in inner_text
    result["hostname_in_dom_innertext"] = HOSTNAME_TOKEN in inner_text
    result["headers_marker_in_dom_innertext"] = HEADERS_MARKER in inner_text
    try:
        locator_hits = page.get_by_text(MARKER, exact=False).count()
    except Exception as exc:
        locator_hits = f"error: {exc}"
    result["marker_locator_hit_count"] = locator_hits

    # 2. select-and-copy - scan click positions down the page, real Ctrl+A /
    # Ctrl+C at each, reading the OS clipboard. Records which position (if
    # any) yields each target string - Flutter's SelectionArea scopes
    # select-all to the widget under the cursor, not the whole document, so a
    # single fixed click point is not representative.
    found_hostname = found_sql = found_marker = found_headers = None
    for y in range(80, 900, 40):
        clip = _select_all_copy_at(page, 250, y)
        if isinstance(clip, str):
            if found_hostname is None and HOSTNAME_TOKEN in clip:
                found_hostname = {"y": y, "clip_len": len(clip)}
            if found_sql is None and SQL_NEEDLE in clip and "WITH counts AS" in clip:
                found_sql = {"y": y, "clip_len": len(clip)}
            if found_marker is None and MARKER in clip:
                found_marker = {"y": y, "clip_len": len(clip)}
            if found_headers is None and HEADERS_MARKER in clip:
                found_headers = {"y": y, "clip_len": len(clip)}
    result["select_copy_hostname"] = found_hostname
    result["select_copy_sql_block"] = found_sql
    result["select_copy_synthetic_body_marker"] = found_marker
    result["select_copy_headers_block"] = found_headers

    # 3. keyboard navigation - real Tab keypresses, record activeElement.
    page.evaluate(
        "document.activeElement && document.activeElement.blur && document.activeElement.blur()"
    )
    focus_trail = []
    for _ in range(8):
        page.keyboard.press("Tab")
        info = page.evaluate(
            "() => { const e = document.activeElement; "
            "return e ? {tag: e.tagName, id: e.id, text: (e.innerText||e.textContent||'').slice(0,40)} : null; }"
        )
        focus_trail.append(info)
    result["tab_focus_trail"] = focus_trail
    return result


def main():
    results = {}
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(permissions=["clipboard-read", "clipboard-write"])
        page = ctx.new_page()
        for name, url in CANDIDATES.items():
            results[name] = measure(page, url)
        ctx.close()
        browser.close()
    json.dump(results, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
