"""D09: the Targets screen - every probed target, host grain by default,
filterable, paged, with a link-based host->port expand.

No client-side state at all: every filter is a named <select>/<input> inside
a GET <form>, so the browser itself puts the filter state into the URL on
submit and a linked URL re-opens the exact same view with zero JS. The same
is true of the row expander - it is a plain link that adds `expand=<host>` to
the query string, re-rendering with that host's port rows inlined.

Host grain here means the UNION of D03/D04's real-name rollup
(`inventory_host_derived`) and D09's own IP-literal rollup
(`inventory_ip_host_derived`, see inventory.inventory_ip_host) - an IP-keyed
target has no hostname to roll up to, but DASHBOARD.md is explicit that those
rows are "kept and flagged, never dropped", so they still need a host-grain
row here, just permanently flagged `kind='ip'` rather than joined by name.

Every value taken from the query string is passed through as a bound `?`
parameter, never spliced into the SQL text - a filter value containing a
quote therefore returns zero rows rather than erroring or (worse) altering
the query.

stdlib only: sqlite3 (via the connection given) + urllib.parse + datetime +
html. No file I/O, no network.
"""
import datetime
import html as html_lib
from urllib.parse import parse_qsl, urlencode

from . import cards, derivations, inventory

DEFAULT_PAGE_SIZE = 50

TAKEOVER_LABELS = {
    "takeoverable": "takeoverable",
    "not_takeoverable": "judged, not takeoverable",
    "never_checked": "never checked",
    "ip_na": "n/a - kind=ip",
}

_TAKEOVER_CASE_SQL = """CASE
    WHEN kind = 'ip' THEN 'ip_na'
    WHEN verdict_takeoverable IS NULL THEN 'never_checked'
    WHEN verdict_takeoverable = 1 THEN 'takeoverable'
    ELSE 'not_takeoverable'
END"""

# value -> days back from `now`; 'never' (last_seen_live IS NULL) is handled
# separately since it isn't a range at all.
_LAST_SEEN_LIVE_RANGES = {"24h": 1, "3d": 3}

# Straight `column = ?` filters - the column already exists under this exact
# name on both halves of the host-grain union.
_EQUALITY_FILTERS = (
    "mcp_confidence", "access", "last_seen_source", "arm", "snapshot", "kind",
)

# Every column selected out of the host-grain union, before the three
# computed columns (domain_class / paas_zone / takeover_code) are appended -
# kept as an explicit list (not `i.*`) so the two UNION ALL halves are
# guaranteed to line up column-for-column regardless of view definition order.
_TARGET_COLUMNS = (
    "target_id", "host", "port", "authority", "kind", "arm", "snapshot",
    "resolution_status", "liveness", "mcp_state", "framework", "cors_scope",
    "verdict_takeoverable", "verdict_review", "provenance", "checked_at",
    "mcp_confidence", "access", "last_seen_live", "last_seen_source",
    "last_seen_live_reason", "port_count",
)

_EMPTY_DATE_CAVEAT = (
    '<b>An empty date is never blank.</b> Every record <em>was</em> '
    "observed — that is how it reached the seed. What is missing is a timestamp on the "
    "observation, and the reason differs: a Censys web-property aggregate carries no scan "
    "time by construction (<code>SOURCE_HAS_NO_TIMESTAMP</code>), while a registry entry is "
    "a <em>publication</em> rather than a sighting (<code>SOURCE_IS_A_LISTING</code>). "
    "Neither is filled in with the run's freeze date. <b>{ip_total} IP-keyed rows</b>, at "
    "this table's own host grain, are kept and flagged rather than dropped — {reason} — "
    "they hold {ip_mcp_positive} MCP-positive results including {ip_open} open, and they "
    "appear in the default view below like any other host row; filter <b>Kind</b> to "
    "isolate or exclude them."
)
cards.assert_no_topic_codes(_EMPTY_DATE_CAVEAT)

IP_KEYED_SUMMARY_SQL = (
    "SELECT count(*), "
    "count(CASE WHEN mcp_confidence != 'NONE' THEN 1 END), "
    "count(CASE WHEN access = 'OPEN' THEN 1 END) "
    "FROM inventory_ip_host_derived"
)


def ip_keyed_summary(conn):
    """(total, mcp_positive, open_count) IP-keyed host rows, at the SAME
    host grain the targets table itself renders - the caveat above must
    never quote a different grain's figure (D24: the pre-fix caveat quoted
    port-grain literals under a host-grain table)."""
    total, mcp_positive, open_count = conn.execute(IP_KEYED_SUMMARY_SQL).fetchone()
    return {"total": total, "mcp_positive": mcp_positive, "open_count": open_count}

FILTER_KEYS = (
    "mcp_confidence", "access", "last_seen_live", "last_seen_source",
    "takeover", "provenance", "arm", "snapshot", "domain_class", "paas_zone",
    "kind",
)


def _select_sql():
    cols = ", ".join(_TARGET_COLUMNS)
    return f"""
WITH targets AS (
    SELECT {cols} FROM inventory_host_derived
    UNION ALL
    SELECT {cols} FROM inventory_ip_host_derived
)
SELECT *, {derivations.domain_class_case_sql('authority', 'kind')} AS domain_class,
       {derivations.paas_zone_case_sql('authority')} AS paas_zone,
       {_TAKEOVER_CASE_SQL} AS takeover_code
FROM targets
"""


def _parse_now(now):
    if now is None:
        return datetime.datetime.now(datetime.timezone.utc)
    if isinstance(now, str):
        return datetime.datetime.fromisoformat(now)
    return now


def _apply_filters(filters, now):
    where, params = [], []

    for key in _EQUALITY_FILTERS:
        value = filters.get(key)
        if value:
            where.append(f"{key} = ?")
            params.append(value)

    domain_class = filters.get("domain_class")
    if domain_class:
        where.append("domain_class = ?")
        params.append(domain_class)

    paas_zone = filters.get("paas_zone")
    if paas_zone:
        where.append("paas_zone = ?")
        params.append(paas_zone)

    takeover = filters.get("takeover")
    if takeover:
        where.append("takeover_code = ?")
        params.append(takeover)

    provenance = filters.get("provenance")
    if provenance:
        if provenance == "ABSENT":
            where.append("provenance IS NULL")
        else:
            where.append("provenance = ?")
            params.append(provenance)

    last_seen_live = filters.get("last_seen_live")
    if last_seen_live == "never":
        where.append("last_seen_live IS NULL")
    elif last_seen_live in _LAST_SEEN_LIVE_RANGES:
        cutoff = _parse_now(now) - datetime.timedelta(days=_LAST_SEEN_LIVE_RANGES[last_seen_live])
        where.append("last_seen_live >= ?")
        params.append(cutoff.isoformat())

    where_sql = f" WHERE {' AND '.join(where)}" if where else ""
    return where_sql, params


def query_targets(conn, filters=None, page=1, page_size=DEFAULT_PAGE_SIZE, now=None):
    """Server-side filtered + paged host-grain rows, plus the total row count
    under the active filter - never the whole inventory shipped to the
    caller."""
    filters = filters or {}
    base = _select_sql()
    where_sql, params = _apply_filters(filters, now)

    total = conn.execute(f"SELECT COUNT(*) FROM ({base}){where_sql}", params).fetchone()[0]

    page = max(page, 1)
    offset = (page - 1) * page_size
    cur = conn.execute(
        f"SELECT * FROM ({base}){where_sql} ORDER BY host, port LIMIT ? OFFSET ?",
        [*params, page_size, offset],
    )
    columns = [d[0] for d in cur.description]
    rows = [dict(zip(columns, r)) for r in cur.fetchall()]
    return rows, total


def port_rows(conn, host):
    """One row per port for a single host, from the port grain
    (`inventory_derived`) - what a row expands to."""
    cur = conn.execute(
        "SELECT port, mcp_state, resolution_status "
        "FROM inventory_derived WHERE host = ? ORDER BY port",
        (host,),
    )
    columns = [d[0] for d in cur.description]
    return [dict(zip(columns, r)) for r in cur.fetchall()]


def takeover_cell(takeover_code):
    return TAKEOVER_LABELS[takeover_code]


def last_seen_cell(last_seen_live, last_seen_live_reason):
    """A NULL last_seen_live always renders its reason code - 'never seen
    live by us' is a first-class value, never a blank cell."""
    if last_seen_live is not None:
        return last_seen_live
    return f"never — {last_seen_live_reason}" if last_seen_live_reason else "never"


def parse_query_string(query_string):
    """URL query string -> a plain filters dict (plus 'page'/'expand' handled
    by the caller) - the inverse of `filters_to_query_string`, so a filter
    state round-trips through a real URL with no hidden client state."""
    pairs = parse_qsl(query_string, keep_blank_values=False)
    return dict(pairs)


def filters_to_query_string(params):
    """Plain dict -> a URL query string, dropping empty values so 'any' never
    appears as a literal query param."""
    return urlencode({k: v for k, v in params.items() if v})


# --- rendering ---------------------------------------------------------------

def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


_MCP_CONFIDENCE_OPTIONS = ("CONFIRMED", "PROBABLE", "INDICATED", "NONE")
_ACCESS_OPTIONS = ("OPEN", "AUTH_GATED", "DISABLED", "UNREACHED")
_LAST_SEEN_LIVE_OPTIONS = (("24h", "last 24h"), ("3d", "last 3 days"), ("never", "never seen live by us"))
_LAST_SEEN_SOURCE_OPTIONS = ("PROBE", "SEED")
_TAKEOVER_OPTIONS = tuple(TAKEOVER_LABELS.items())
_KIND_OPTIONS = ("name", "ip")


def _distinct(conn, expr, source="inventory_host_derived"):
    rows = conn.execute(
        f"SELECT DISTINCT {expr} FROM {source} WHERE {expr} IS NOT NULL ORDER BY {expr}"
    ).fetchall()
    return [r[0] for r in rows]


def _select_field(name, options, current, label):
    opts = ['<option value="">any</option>']
    for value, text in options:
        selected = " selected" if value == current else ""
        opts.append(f'<option value="{_e(value)}"{selected}>{_e(text)}</option>')
    return f'<label>{_e(label)}<select name="{name}">{"".join(opts)}</select></label>'


def _parse_page(raw):
    """Coerce the `page` query param defensively: anything that isn't a
    positive int (missing, 'abc', '-1', '3.5') falls back to page 1 rather
    than raising - a malformed query string must render a page, not drop
    the connection. Returns (page, note) where `note` is a human-readable
    string when the raw value was rejected, else None."""
    if raw is None:
        return 1, None
    try:
        page = int(raw)
    except ValueError:
        return 1, f"page {raw!r} isn't a number - showing page 1."
    if page < 1:
        return 1, f"page {page} is out of range - showing page 1."
    return page, None


def render_body(conn, query_string, page_size=DEFAULT_PAGE_SIZE, now=None):
    params = parse_query_string(query_string)
    page, page_note = _parse_page(params.get("page"))
    expanded = {h for h in (params.get("expand") or "").split(",") if h}
    filters = {k: params.get(k, "") for k in FILTER_KEYS}

    rows, total = query_targets(conn, filters, page=page, page_size=page_size, now=now)

    provenance_values = _distinct(conn, "provenance") + ["ABSENT"]
    arm_values = _distinct(conn, "arm")
    snapshot_values = _distinct(conn, "snapshot")
    domain_class_values = _distinct(conn, "domain_class",
                                     source=f"({_select_sql()})")

    def _opt_pairs(values):
        return [(v, v) for v in values]

    filter_html = "".join([
        _select_field("mcp_confidence", _opt_pairs(_MCP_CONFIDENCE_OPTIONS), filters["mcp_confidence"], "MCP confidence"),
        _select_field("access", _opt_pairs(_ACCESS_OPTIONS), filters["access"], "Access"),
        _select_field("last_seen_live", _LAST_SEEN_LIVE_OPTIONS, filters["last_seen_live"], "Last seen live"),
        _select_field("last_seen_source", _opt_pairs(_LAST_SEEN_SOURCE_OPTIONS), filters["last_seen_source"], "Last seen source"),
        _select_field("takeover", _TAKEOVER_OPTIONS, filters["takeover"], "Takeover"),
        _select_field("provenance", _opt_pairs(provenance_values), filters["provenance"], "Provenance"),
        _select_field("arm", _opt_pairs(arm_values), filters["arm"], "Arm"),
        _select_field("snapshot", _opt_pairs(snapshot_values), filters["snapshot"], "Snapshot"),
        _select_field("domain_class", _opt_pairs(domain_class_values), filters["domain_class"], "Domain class"),
        _select_field("kind", _opt_pairs(_KIND_OPTIONS), filters["kind"], "Kind"),
        f'<label>Zone<input name="paas_zone" value="{_e(filters["paas_zone"])}" placeholder="e.g. workers.dev"></label>',
        '<button type="submit">Apply</button>',
    ])

    persisted = {k: v for k, v in params.items() if k in FILTER_KEYS and v}

    body_rows = []
    for row in rows:
        host = row["host"]
        if host in expanded:
            still_expanded = expanded - {host}
            arrow, exp_val = "▾", ",".join(sorted(still_expanded))
        else:
            arrow, exp_val = "▸", ",".join(sorted(expanded | {host}))
        toggle_qs = filters_to_query_string({**persisted, "expand": exp_val, "page": str(page)})
        body_rows.append(
            f'<tr><td class="exp"><a href="?{toggle_qs}">{arrow}</a></td>'
            f'<td class="mono">{_e(host)}</td><td class="n">{row["port_count"]}</td>'
            f'<td>{_e(row["mcp_confidence"])}</td><td>{_e(row["access"]) or "—"}</td>'
            f'<td>{_e(last_seen_cell(row["last_seen_live"], row["last_seen_live_reason"]))}</td>'
            f'<td>{_e(row["last_seen_source"]) or "—"}</td>'
            f'<td>{_e(takeover_cell(row["takeover_code"]))}</td>'
            f'<td>{_e(row["checked_at"]) or "—"}</td>'
            f'<td>{_e(row["arm"])}</td></tr>'
        )
        if host in expanded:
            for port_row in port_rows(conn, host):
                body_rows.append(
                    f'<tr class="sub"><td></td>'
                    f'<td class="mono">:{port_row["port"]} → {_e(port_row["mcp_state"])}</td>'
                    f'<td colspan="8">{_e(port_row["resolution_status"])}</td></tr>'
                )

    if not rows and total > 0:
        # A valid page number past the last one - the row set is legitimately
        # empty, but an empty <tbody> under a count claiming `total` rows
        # reads as a bug, not a boundary. Say so and link back to page 1.
        back_qs = filters_to_query_string(persisted)
        table_html = (
            '<div class="tblwrap"><p class="null">No rows on this page '
            f'(page {page} of {total} row{"s" if total != 1 else ""} under the active filter). '
            f'<a href="?{back_qs}">Back to page 1</a>.</p></div>'
        )
    else:
        table_html = (
            '<div class="tblwrap"><table><thead><tr>'
            "<th></th><th>Host</th><th class=\"n\">Ports</th><th>Confidence</th><th>Access</th>"
            "<th>Last seen live</th><th>Source</th><th>Takeover</th><th>Checked</th><th>Arm</th>"
            "</tr></thead><tbody>"
            + "".join(body_rows)
            + "</tbody></table></div>"
        )

    ip_summary = ip_keyed_summary(conn)
    empty_date_caveat = _EMPTY_DATE_CAVEAT.format(
        ip_total=ip_summary["total"],
        ip_mcp_positive=ip_summary["mcp_positive"],
        ip_open=ip_summary["open_count"],
        reason=inventory.IP_EXCLUSION_REASON,
    )
    ip_summary_details = (
        "<details><summary>show the query</summary><pre>"
        f"{_e(IP_KEYED_SUMMARY_SQL)}</pre></details>"
    )

    page_note_html = f'<p class="null">{_e(page_note)}</p>' if page_note else ""

    return (
        '<section id="targets"><h2>Every probed target '
        '<span class="n">host grain · expand a row for its ports</span></h2>'
        f'<form class="filters" method="get">{filter_html}'
        f'<div class="count">{total} host row{"s" if total != 1 else ""} under the active filter</div>'
        "</form>"
        f"{page_note_html}"
        f"{table_html}"
        f'<div class="caveat">{empty_date_caveat}{ip_summary_details}</div>'
        "</section>"
    )
