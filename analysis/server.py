"""python -m analysis serve [--port N] [--db PATH] [--snapshots-root PATH]

A single stdlib process serving every screen (Funnel / Targets / Runs /
Drilldown & chat) over the live census.sqlite. Binds 127.0.0.1 ONLY - every
page is full of real hostnames, so this must never be reachable off-box.

stdlib only: http.server + sqlite3. No other outbound socket is opened here;
the `claude` subprocess the chat (D15/D16) shells out to is this layer's one
exception to "no network path", and it isn't wired up yet.
"""
import html
import http.server
import os
import sqlite3
from urllib.parse import parse_qsl, urlsplit

from . import funnel, load, runs, targets

DEFAULT_PORT = 8765

NAV = (
    ("funnel", "Funnel"),
    ("targets", "Targets"),
    ("runs", "Runs"),
    ("drill", "Drilldown &amp; chat"),
)

_STYLE = """
body{font:14px/1.5 -apple-system,sans-serif;margin:0;color:#1a1a1a;background:#fff}
.wrap{max-width:1100px;margin:0 auto;padding:0 20px}
header.top{border-bottom:1px solid #ddd;background:#fafafa}
h1{font-size:19px;margin:14px 0 2px}
.sub{color:#666;margin:0 0 10px;font-size:13px}
nav{display:flex;gap:2px;flex-wrap:wrap}
nav a{display:inline-block;padding:9px 14px;text-decoration:none;color:#444;
  border-bottom:2px solid transparent;font-size:13.5px}
nav a[aria-selected=true]{color:#0a5;border-bottom-color:#0a5;font-weight:600}
.banner{background:#f2f8f4;border:1px solid #ddd;border-radius:7px;
  padding:10px 14px;margin:16px 0;font-size:13px}
.banner b{font-weight:600}
"""


class MissingDatabaseError(Exception):
    def __init__(self, db_path):
        super().__init__(db_path)
        self.db_path = db_path


class StaleMaterialisationError(Exception):
    """`inventory` is missing or is still a VIEW (a database built before
    D18's load.py) - every render path here now assumes the materialised
    TABLE exists, and querying the un-materialised recursive view instead
    is exactly the 9-minute GET / hang D18 measured. Caught at server
    start-up, not discovered by a render path timing out."""

    def __init__(self, db_path):
        super().__init__(db_path)
        self.db_path = db_path


def _materialised_tables_are_current(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT type FROM sqlite_master WHERE name='inventory'"
        ).fetchone()
        return row is not None and row[0] == "table"
    finally:
        conn.close()


def banner_data(db_path, snapshots_root=None):
    """Which snapshots the live DB has loaded, which the snapshot root on
    disk has but the DB doesn't (split into "excluded for a known, recorded
    reason" - D19 - versus genuinely unexplained), and each loaded
    snapshot's SHA256SUMS status - never a single green tick, always the
    not-verifiable ones named."""
    conn = load_readonly_connection(db_path)
    try:
        loaded = sorted(r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM seed"))
        statuses = {}
        for snap, status in conn.execute("SELECT snapshot, status FROM provenance WHERE kind='checksum'"):
            statuses.setdefault(snap, set()).add(status)
        try:
            excluded = dict(conn.execute("SELECT snapshot, reason FROM load_exclusions"))
        except sqlite3.OperationalError:
            # A database written before D19 has no load_exclusions table -
            # that's simply zero recorded exclusions, not an error.
            excluded = {}
    finally:
        conn.close()

    on_disk = load.discover_snapshot_ids(snapshots_root or load.SNAPSHOTS_ROOT)
    not_loaded = [s for s in on_disk if s not in loaded and s not in excluded]
    total = len(set(on_disk) | set(loaded)) if on_disk else len(loaded)

    verified = [s for s in loaded if statuses.get(s) == {"verified"}]
    not_verifiable = [s for s in loaded if "not_verifiable" in statuses.get(s, set())]

    return {
        "loaded": loaded,
        "total": total,
        "not_loaded": not_loaded,
        "excluded": excluded,
        "verified": verified,
        "not_verifiable": not_verifiable,
    }


def load_readonly_connection(db_path):
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def render_banner(data):
    loaded, total = data["loaded"], data["total"]
    parts = [f"<b>{len(loaded)} of {total} snapshots loaded</b>"]
    if loaded:
        parts.append(" &mdash; " + " &middot; ".join(html.escape(s) for s in loaded) + ".")
    if data["not_loaded"]:
        names = ", ".join(html.escape(s) for s in data["not_loaded"])
        parts.append(
            f" <b>Not loaded:</b> {names}, so every denominator here means "
            f"{len(loaded)} of {total}."
        )
    if data["excluded"]:
        reasons = "; ".join(
            f"{html.escape(s)} &mdash; {html.escape(r)}" for s, r in sorted(data["excluded"].items())
        )
        parts.append(f" <b>Excluded:</b> {reasons}.")
    nv = data["not_verifiable"]
    if nv:
        names = ", ".join(html.escape(s) for s in nv)
        parts.append(
            f" SHA256SUMS: {len(data['verified'])} verified, {len(nv)} not "
            f"verifiable ({names} carry no sums file)."
        )
    elif loaded:
        parts.append(f" SHA256SUMS: {len(data['verified'])} verified.")
    return "<div class=\"banner\">" + "".join(parts) + "</div>"


def render_page(active, banner_html, body_html):
    nav_html = "".join(
        f'<a href="/{key}" aria-selected="{"true" if key == active else "false"}">{label}</a>'
        for key, label in NAV
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>MCP census — dashboard</title>
<style>{_STYLE}</style></head><body>
<header class="top"><div class="wrap">
  <h1>MCP census — dashboard</h1>
  <p class="sub">Local read-only view over every frozen snapshot in snapshots/.</p>
  <nav role="tablist">{nav_html}</nav>
</div></header>
<div class="wrap">
{banner_html}
{body_html}
</div>
</body></html>"""


_ROUTES = {
    "/": "funnel",
    "/funnel": "funnel",
    "/targets": "targets",
    "/runs": "runs",
    "/drill": "drill",
}

# The chat turn-execution itself is D15/D16's, not yet wired to a live route
# (no POST handler exists here). This is the form the drill route has
# carried since the routing skeleton (D07), left beside D11's own drilldown
# header/state table. D17 adds the one piece a static placeholder can't do:
# a followup link (analysis/cards.py) points here with `?q=...&sql=...`, and
# this renders that question already in the input box with the originating
# card's SQL shown as context above it - "pre-seeded", not auto-asked.
def _chat_form_html(question=None, sql_context=None):
    context_html = ""
    if sql_context:
        context_html = (
            '<p class="ctx">Following up on:</p>'
            f'<pre class="ctx">{html.escape(sql_context)}</pre>'
            f'<input type="hidden" name="sql" value="{html.escape(sql_context)}">'
        )
    q_attr = f' value="{html.escape(question)}"' if question else ""
    return (
        '<p>The chat below queries this database.</p>'
        f"{context_html}"
        '<form class="ask" id="chat-form">'
        f'<input name="q" placeholder="Ask about this run&#8230;"{q_attr}>'
        '<button type="submit">Ask</button></form>'
        '<div id="chat-log"></div>'
    )


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        split = urlsplit(self.path)
        tab = _ROUTES.get(split.path)
        if tab is None:
            self._send(404, "not found")
            return
        data = banner_data(self.server.db_path, self.server.snapshots_root)
        if tab == "targets":
            conn = load_readonly_connection(self.server.db_path)
            try:
                body = targets.render_body(conn, split.query)
            finally:
                conn.close()
        elif tab == "funnel":
            params = dict(parse_qsl(split.query))
            conn = load_readonly_connection(self.server.db_path)
            try:
                body = funnel.render_body(
                    conn, watch_dir=self.server.watch_dir, provenance=params.get("provenance") or None,
                )
            finally:
                conn.close()
        elif tab == "runs":
            conn = load_readonly_connection(self.server.db_path)
            try:
                body = runs.render_runs_body(conn, watch_dir=self.server.watch_dir)
            finally:
                conn.close()
        else:
            params = dict(parse_qsl(split.query))
            conn = load_readonly_connection(self.server.db_path)
            try:
                snapshot = params.get("snapshot") or runs.latest_snapshot(conn)
                chat_html = _chat_form_html(question=params.get("q"), sql_context=params.get("sql"))
                extra = runs.render_run_picker_html(conn, selected=snapshot) + chat_html
                body = runs.render_drilldown_body(conn, snapshot, extra_html=extra)
            finally:
                conn.close()
        page = render_page(tab, render_banner(data), body)
        self._send(200, page)

    def _send(self, status, body):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class DashboardServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def make_server(port=DEFAULT_PORT, db_path=None, snapshots_root=None, watch_dir=None):
    """Build (but do not start) the server. Binds 127.0.0.1 ONLY - there is
    no parameter to change the host, on purpose."""
    db_path = db_path or load.DB_PATH
    if not os.path.exists(db_path):
        raise MissingDatabaseError(db_path)
    if not _materialised_tables_are_current(db_path):
        raise StaleMaterialisationError(db_path)
    server = DashboardServer(("127.0.0.1", port), Handler)
    server.db_path = db_path
    server.snapshots_root = snapshots_root
    server.watch_dir = watch_dir
    return server


def serve(port=DEFAULT_PORT, db_path=None, snapshots_root=None, watch_dir=None, ready=None):
    """Blocking call: build the server and serve forever. `ready`, if given,
    is called with the bound server once it is listening - the test seam
    that lets a test hit a real ephemeral port without a race."""
    server = make_server(port, db_path, snapshots_root, watch_dir)
    if ready is not None:
        ready(server)
    try:
        server.serve_forever()
    finally:
        server.server_close()
