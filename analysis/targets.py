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
import re
from urllib.parse import parse_qsl, urlencode

from . import cards, classify, derive, inventory

DEFAULT_PAGE_SIZE = 50
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 200
# D54: (page - 1) * page_size is bound into a SQLite OFFSET; sqlite3 raises
# OverflowError once that product leaves 64-bit signed range, which a raw
# `page=99999999999999999999` turns into an unhandled 500. No real page
# count ever gets near this - it exists purely as a safety ceiling below
# 2**63 / MAX_PAGE_SIZE.
MAX_SAFE_PAGE = 10**15

TAKEOVER_LABELS = {
    "takeoverable": "takeoverable",
    "not_takeoverable": "judged, not takeoverable",
    "never_checked": "never checked",
    "not_dark": "not dark",
    # D36: punctuated the same way `last_seen_cell`'s "never — <reason>"
    # is - the two "a reason stands in for a value" cells on this table must
    # read consistently rather than one using an ASCII hyphen.
    "ip_na": "n/a — kind=ip",
}

# D35: a live host was never in scope for a takeover verdict at all - stage 4
# only ever judges the WIDE-dark subset (NO_DNS / DANGLING_CNAME /
# DEAD_A_RECORD, the same list retractions.py reads verdicts.resolution_status
# against), so that is the boundary used here too. Before this fix, any live
# host with no verdict row read 'never checked', which told the reader the
# pipeline had skipped it rather than that it was correctly out of scope -
# on the real census this misclassified 38,619 rows.
#
# D37: D35's own CASE tested `resolution_status` before `verdict_takeoverable`,
# so any host whose CURRENT resolution_status is live but that still carries a
# real stage-4 verdict (the verdict is frozen from when it was probed dark;
# cache is sacred, so it is never recomputed - see coppertruth.net: ALIVE_NOT_MCP
# today, RDAP_UNREGISTERED/takeoverable=1 from when it was probed dark) had
# its verdict overwritten as 'not dark'. A verdict that EXISTS always wins
# over a liveness inference: check verdict_takeoverable FIRST.
_TAKEOVER_CASE_SQL = """CASE
    WHEN kind = 'ip' THEN 'ip_na'
    WHEN verdict_takeoverable = 1 THEN 'takeoverable'
    WHEN verdict_takeoverable = 0 THEN 'not_takeoverable'
    WHEN resolution_status NOT IN ('NO_DNS', 'DANGLING_CNAME', 'DEAD_A_RECORD') THEN 'not_dark'
    ELSE 'never_checked'
END"""

# value -> days back from `now`; 'never' (last_seen_live IS NULL) is handled
# separately since it isn't a range at all.
_LAST_SEEN_LIVE_RANGES = {"24h": 1, "3d": 3}

# D108: the ranges above are nested (24h subset of 3d), so together with
# 'never' they only ever reach rows dated within the widest range or NULL -
# a row with a real, non-NULL date older than the widest range had no option
# that returned it at all. 'older' is the tail: everything before the widest
# range's cutoff that isn't NULL.
_LAST_SEEN_LIVE_WIDEST_DAYS = max(_LAST_SEEN_LIVE_RANGES.values())

# Straight `column = ?` filters - the column already exists under this exact
# name on both halves of the host-grain union. mcp_state/arm/takeover are
# NOT here (RV10 made them multi-select, handled separately as IN clauses).
_EQUALITY_FILTERS = (
    "mcp_confidence", "snapshot", "kind",
)

# RV10: the user's dashboard review decided multi-select for exactly these
# three axes; every other axis stays single-select. A repeated query-string
# key on one of these (`?mcp_state=A&mcp_state=B`) is preserved as a tuple
# of every value given, instead of `parse_query_string`'s dict-collapse-to-
# last-value behaviour every other key keeps.
MULTI_SELECT_KEYS = ("mcp_state", "takeover", "arm")

# Every column selected out of the host-grain union, before the
# takeover_code computed column is appended - kept as an explicit list (not
# `i.*`) so the two UNION ALL halves are guaranteed to line up column-for-
# column regardless of view definition order. domain_class/paas_zone are
# D44 stored columns on inventory_host_derived/inventory_ip_host_derived
# (derive.py's DOMAIN_COLUMNS_SQL) - read directly rather than re-derived
# here a second time.
_TARGET_COLUMNS = (
    "target_id", "host", "port", "authority", "kind", "arm", "snapshot",
    "resolution_status", "liveness", "mcp_state", "framework", "cors_scope",
    "verdict_takeoverable", "verdict_review", "checked_at",
    # RV09: verdict_takeoverable/verdict_review/checked_at above are ranked
    # independently of `port` (the mcp_confidence-representative port) -
    # `takeover_port` names which port they actually came from, so the row
    # can say when its takeover verdict is not the same port as its state.
    "takeover_port",
    "mcp_confidence", "access", "last_seen_live", "last_seen_source",
    "last_seen_live_reason", "port_count", "domain_class", "paas_zone",
)

_EMPTY_DATE_CAVEAT = (
    '<b>An empty date is never blank.</b> Every record <em>was</em> '
    "observed — that is how it reached the seed. What is missing is a timestamp on the "
    "observation, and the reason differs: a Censys web-property aggregate carries no scan "
    "time by construction (<code>SOURCE_HAS_NO_TIMESTAMP</code>), while a registry entry is "
    "a <em>publication</em> rather than a sighting (<code>SOURCE_IS_A_LISTING</code>). "
    "Neither is filled in with the run's freeze date. <b>{ip_total} IP-keyed rows</b>, "
    "counted across the whole census and not scoped to the filter above, "
    "are kept and flagged rather than dropped — {reason} — "
    "they hold {ip_mcp_positive} MCP-positive results including {ip_open} open, and they "
    "{view_clause}."
)
cards.assert_no_topic_codes(_EMPTY_DATE_CAVEAT)


def _ip_rows_surviving_filter(conn, filters, now):
    """D78: the count of IP-keyed host rows (`inventory_ip_host_derived`,
    the same table `ip_keyed_summary` reads) that still match the FULL
    active filter combination - every axis in `FILTER_KEYS`, run through the
    exact same `_apply_filters` the table above uses, not just `kind`.
    `domain_class=CUSTOM_DOMAIN`, `takeover=not_dark` and any `paas_zone`
    value each exclude every IP row just as completely as `?kind=name`
    does - none of those rows have a domain to classify, a PaaS zone, or an
    in-scope takeover verdict - so the caveat's clause has to be driven by
    this count, not by which single axis happened to produce it."""
    cols = ", ".join(_TARGET_COLUMNS)
    base = f"SELECT {cols}, {_TAKEOVER_CASE_SQL} AS takeover_code FROM inventory_ip_host_derived"
    where_sql, params = _apply_filters(filters, now)
    return conn.execute(f"SELECT COUNT(*) FROM ({base}){where_sql}", params).fetchone()[0]


def _ip_view_clause(surviving_count):
    """D56/D78: the caveat used to unconditionally claim the IP-keyed rows
    'appear in the default view below like any other host row' - true only
    when the active filter combination isn't excluding all of them. The
    flip is decided from `surviving_count` (host grain, computed by
    `_ip_rows_surviving_filter` over every active filter at once), never
    from which single axis was set - see that function's docstring for why
    a `kind`-only special case under-fires on the other ten axes."""
    if surviving_count == 0:
        return (
            "are excluded from the view below by the active filter "
            "combination above rather than appearing as host rows"
        )
    return (
        "appear in the default view below like any other host row; filter "
        "<b>Kind</b> to isolate or exclude them"
    )

IP_KEYED_SUMMARY_SQL = (
    "SELECT count(*), "
    "count(CASE WHEN mcp_confidence != 'NONE' THEN 1 END), "
    "count(CASE WHEN access = 'OPEN' THEN 1 END) "
    "FROM inventory_ip_host_derived"
)


# D57: the "which snapshots contributed" followup used to seed the chat
# with IP_KEYED_SUMMARY_SQL, which has no snapshot column at all - a
# question the seeded query cannot answer. `snapshots_seen` (D25/D03, JSON-
# array of every snapshot that ever saw the row) is the real answer.
IP_KEYED_BY_SNAPSHOT_SQL = (
    "SELECT sn.value AS snapshot, count(*) AS ip_keyed_rows "
    "FROM inventory_ip_host_derived i, json_each(i.snapshots_seen) sn "
    "GROUP BY sn.value ORDER BY sn.value"
)


def ip_keyed_summary(conn):
    """(total, mcp_positive, open_count) IP-keyed host rows, at the SAME
    host grain the targets table itself renders - the caveat above must
    never quote a different grain's figure (D24: the pre-fix caveat quoted
    port-grain literals under a host-grain table)."""
    total, mcp_positive, open_count = conn.execute(IP_KEYED_SUMMARY_SQL).fetchone()
    return {"total": total, "mcp_positive": mcp_positive, "open_count": open_count}

FILTER_KEYS = (
    "mcp_confidence", "mcp_state", "last_seen_live", "last_seen_source",
    "takeover", "arm", "snapshot", "domain_class", "paas_zone",
    "kind", "host", "dark_reach", "review",
)

# RV23: `verdict_review` collapses to three states a reader needs to tell
# apart - the judge deferred (1), the judge answered (0), and no verdict was
# ever in scope for this row (NULL, e.g. a live host or an IP-keyed target).
# Named rather than a raw boolean+NULL so "answered" and "out_of_scope" (both
# NULL-adjacent in the raw column) can never be conflated - that conflation
# is exactly what this story exists to prevent.
_REVIEW_STATE_CASE = """CASE
    WHEN verdict_review = 1 THEN 'deferred'
    WHEN verdict_review = 0 THEN 'answered'
    ELSE 'out_of_scope'
END"""

_REVIEW_STATE_ORDER = ("deferred", "answered", "out_of_scope")

_REVIEW_LABELS = {
    "deferred": "deferred - the judge refused to guess",
    "answered": "answered - the judge reached a verdict",
    "out_of_scope": "out of scope - no verdict was ever in scope",
}

# Same shape as `_FILTER_UNION_SOURCE` above - both host-grain halves, cheap
# (a single column, no CASE re-evaluation over the takeover_code computation)
# and visible to a value that occurs only among IP-keyed rows.
_REVIEW_FILTER_UNION_SOURCE = (
    "(SELECT verdict_review FROM inventory_host_derived "
    "UNION ALL SELECT verdict_review FROM inventory_ip_host_derived)"
)


def _review_state_values(conn):
    """RV03: the axis's own DB-driven distinct values (like arm/snapshot),
    not a hardcoded 3-tuple - a census where every row is out_of_scope (no
    stage-4 verdict has landed at all) must suppress this control, the same
    rule `_apply_axis_suppression` already enforces for arm/snapshot."""
    rows = conn.execute(
        f"SELECT DISTINCT {_REVIEW_STATE_CASE} FROM {_REVIEW_FILTER_UNION_SOURCE}"
    ).fetchall()
    return [r[0] for r in rows]


def _ordered_review_options(values):
    present = set(values)
    return [(v, _REVIEW_LABELS[v]) for v in _REVIEW_STATE_ORDER if v in present]


_REVIEW_DEFERRAL_NOTE = (
    '<p class="null">Deferred means stage 4 had no basis to judge: the A '
    "record is dead, no provider fingerprint matched, and RDAP could not say "
    "whether the domain is still registered - so it declined to guess rather "
    "than produce a false verdict.</p>"
)

# RV23 requirement: reconcile with review.py's own queue, or say why not.
# review.py reads runs/ - the LIVE pipeline's own run directories, which can
# be mid-write and are a different vintage from the frozen, checksummed
# snapshots this page loads - so the two counts are never lined up here, and
# that is stated rather than left for a reader to discover as a silent
# mismatch.
_REVIEW_RECONCILIATION_NOTE = (
    '<p class="null">This count is over the loaded census snapshots, not '
    "over runs/ - the live pipeline's own run directories, which review.py's "
    "queues read directly and can be mid-write. The two are different "
    "vintages and are not reconciled here.</p>"
)

# D92: the ONLY way to select the exact rows `_dark_reachability_caveat`
# describes - a name that IS wide-dark on some port but whose host-grain
# row (the strongest port wins the rollup) reads live instead, so no other
# axis on this table can ever isolate it. Mirrors DARK_REACHABILITY_SQL's
# own CTEs so a row this filter selects is always exactly a row that CTE
# counts as "hidden".
_HIDDEN_DARK_WHERE = (
    "host IN (SELECT DISTINCT host FROM inventory WHERE kind != 'ip' "
    "AND resolution_status IN ('NO_DNS', 'DANGLING_CNAME', 'DEAD_A_RECORD')) "
    "AND host NOT IN (SELECT DISTINCT host FROM inventory_host_derived "
    "WHERE resolution_status IN ('NO_DNS', 'DANGLING_CNAME', 'DEAD_A_RECORD'))"
)
_DARK_REACH_OPTIONS = (
    ("hidden", "hidden by rollup (dark on a losing port)"),
)


def _select_sql():
    cols = ", ".join(_TARGET_COLUMNS)
    return f"""
WITH targets AS (
    SELECT {cols} FROM inventory_host_derived
    UNION ALL
    SELECT {cols} FROM inventory_ip_host_derived
)
SELECT *, {_TAKEOVER_CASE_SQL} AS takeover_code
FROM targets
"""


def _parse_now(now):
    """`now` must already be resolved - see `census_now`. There is
    deliberately no wall-clock fallback here: the census is a frozen set of
    snapshots (the newest observation loaded is 2026-08-17), so `datetime.
    now()` only gets further from every date in it, and is exactly the D30
    defect (both `last_seen_live` range filters return 0 rows forever)."""
    if isinstance(now, str):
        return datetime.datetime.fromisoformat(now)
    return now


def census_now(conn):
    """The census's own latest observation - the anchor every 'last N' range
    filter is relative to, instead of the wall clock. `last_seen_live` is
    already normalised (derive.py) to one canonical, string-comparable
    representation, so MAX() over it is safe. Falls back to a fixed epoch
    (never `datetime.now()`) on a census with zero timestamped rows, so a
    range filter against it honestly returns nothing rather than lying about
    what 'now' means."""
    row = conn.execute("SELECT MAX(last_seen_live) FROM inventory_derived").fetchone()
    if row[0] is None:
        return datetime.datetime.min.replace(tzinfo=datetime.timezone.utc)
    return _parse_now(row[0])


def _as_tuple(value):
    """Normalises a filter value to a tuple of strings to IN-match against.
    Accepts a bare string - every pre-RV10 caller (and every test in this
    suite) passes `{"arm": "x"}`, never `{"arm": ("x",)}` - as well as an
    already-multi tuple/list from `render_body`'s query-string parsing.
    `IN (?)` with one bound value is exactly `= ?`, so single-string callers
    see no behaviour change at all."""
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _multi_where(where, params, column, values):
    """RV10: OR within one axis - every value in `values` is a real option,
    bound (never spliced) into an `IN (?, ?, ...)` clause. A caller that
    ANDs several of these together (one per axis, `_apply_filters`'s own
    loop) gets exactly the "OR within axis, AND across axes" contract the
    story requires. No-op when `values` is empty - the axis is then
    unconstrained, never a clause that matches nothing."""
    if not values:
        return
    where.append(f"{column} IN ({', '.join('?' for _ in values)})")
    params.extend(values)


def _apply_filters(filters, now):
    where, params = [], []

    for key in _EQUALITY_FILTERS:
        value = filters.get(key)
        if value:
            where.append(f"{key} = ?")
            params.append(value)

    _multi_where(where, params, "mcp_state", _as_tuple(filters.get("mcp_state")))
    _multi_where(where, params, "arm", _as_tuple(filters.get("arm")))
    _multi_where(where, params, "takeover_code", _as_tuple(filters.get("takeover")))

    host_substring = filters.get("host")
    if host_substring:
        # D54: without ESCAPE, a user-typed '%' or '_' is a LIKE wildcard
        # rather than a literal character (?host=%25 or ?host=_ each
        # matched every row). Escaping the escape character itself first
        # means a literal backslash in the search term can never be
        # mistaken for part of an escape sequence.
        escaped = (
            host_substring.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        where.append("host LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")

    domain_class = filters.get("domain_class")
    if domain_class:
        where.append("domain_class = ?")
        params.append(domain_class)

    paas_zone = filters.get("paas_zone")
    if paas_zone:
        where.append("paas_zone = ?")
        params.append(paas_zone)

    last_seen_source = filters.get("last_seen_source")
    if last_seen_source:
        if last_seen_source == "ABSENT":
            where.append("last_seen_source IS NULL")
        else:
            where.append("last_seen_source = ?")
            params.append(last_seen_source)

    dark_reach = filters.get("dark_reach")
    if dark_reach == "hidden":
        where.append(_HIDDEN_DARK_WHERE)

    review = filters.get("review")
    if review == "deferred":
        where.append("verdict_review = 1")
    elif review == "answered":
        where.append("verdict_review = 0")
    elif review == "out_of_scope":
        where.append("verdict_review IS NULL")

    last_seen_live = filters.get("last_seen_live")
    if last_seen_live == "never":
        where.append("last_seen_live IS NULL")
    elif last_seen_live == "older":
        # D108: the tail beyond the widest named range - a real date exists
        # but is older than every range option can reach.
        cutoff = (_parse_now(now) - datetime.timedelta(days=_LAST_SEEN_LIVE_WIDEST_DAYS)).replace(microsecond=0)
        where.append("last_seen_live IS NOT NULL AND last_seen_live < ?")
        params.append(cutoff.isoformat())
    elif last_seen_live in _LAST_SEEN_LIVE_RANGES:
        # microsecond=0 so the cutoff's isoformat() matches last_seen_live's
        # own canonical shape (derive.py's strftime drops microseconds too) -
        # a length mismatch between the two is exactly how a naive/aware pair
        # compared wrong before D30.
        cutoff = (_parse_now(now) - datetime.timedelta(days=_LAST_SEEN_LIVE_RANGES[last_seen_live])).replace(microsecond=0)
        where.append("last_seen_live >= ?")
        params.append(cutoff.isoformat())

    where_sql = f" WHERE {' AND '.join(where)}" if where else ""
    return where_sql, params


def query_targets(conn, filters=None, page=1, page_size=DEFAULT_PAGE_SIZE, now=None):
    """Server-side filtered + paged host-grain rows, plus the total row count
    under the active filter - never the whole inventory shipped to the
    caller. `now` anchors the `last_seen_live` range filters; if not given it
    defaults to `census_now(conn)`, never the wall clock (D30)."""
    filters = filters or {}
    resolved_now = _parse_now(now) if now is not None else census_now(conn)
    base = _select_sql()
    where_sql, params = _apply_filters(filters, resolved_now)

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


def _port_select_sql():
    """The port grain (`inventory_derived` already carries both the
    real-name and IP-literal rows - see inventory.py's `inventory` table),
    with the same `takeover_code` computed column the host-grain select
    carries, so `_apply_filters`' `takeover`/`kind`/etc clauses run
    unchanged against either grain."""
    return f"SELECT *, {_TAKEOVER_CASE_SQL} AS takeover_code FROM inventory_derived"


def probe_target_orphans_and_hidden(conn, filters, now):
    """D68: `query_targets`'s `total` (host grain) and `probe_target_total`'s
    `port_total` (port grain) apply the SAME filter independently at each
    grain, so neither figure contains the other. `orphans` - port rows that
    match the filter whose host's OWN representative port didn't, so the
    host is absent from the host-grain result entirely (e.g. a host whose
    only OPEN port lost the host-grain rollup to a stronger AUTH_GATED port
    on the same host still contributes that OPEN port row here). `hidden` -
    ports of a host that DOES survive the host-grain filter, but that
    themselves don't match it, so the port-grain figure excludes them even
    though their host is listed above. Both are computed over the FULL
    filtered population, never the current page."""
    where_sql, params = _apply_filters(filters, now)
    # No DISTINCT needed: `_select_sql()`'s two UNION ALL halves are each
    # already one row per host (the host-grain rollup's own ROW_NUMBER()=1
    # filter), and the halves partition on `kind`, so `host` values across
    # them never collide - a DISTINCT here would be exactly D32's guarded-
    # against full-union rescan for a constant the rollup already holds.
    sql = f"""
WITH host_filtered AS (
    SELECT host FROM ({_select_sql()}){where_sql}
),
port_filtered AS (
    SELECT host FROM ({_port_select_sql()}){where_sql}
)
SELECT
    (SELECT COUNT(*) FROM port_filtered
     WHERE host NOT IN (SELECT host FROM host_filtered)),
    (SELECT COUNT(*) FROM inventory_derived
     WHERE host IN (SELECT host FROM host_filtered))
    - (SELECT COUNT(*) FROM port_filtered
       WHERE host IN (SELECT host FROM host_filtered))
"""
    orphans, hidden = conn.execute(sql, [*params, *params]).fetchone()
    return {"orphans": orphans, "hidden": hidden}


def probe_target_total(conn, filters, now):
    """The port grain, counted AT the port grain - the active filter run
    directly against `inventory_derived` (one row per host:port) rather than
    SUM(port_count) over the matching HOST rows. `port_count` is a host's
    TOTAL port count, so summing it under a filter like
    mcp_confidence=CONFIRMED double-counted every other port of a host whose
    strongest port happened to match - e.g. multi.example:443 is CONFIRMED
    and multi.example:8080 is not, but the host-grain row (representative:
    443) carried port_count=2 into the CONFIRMED sum (D49)."""
    base = _port_select_sql()
    where_sql, params = _apply_filters(filters, now)
    return conn.execute(
        f"SELECT COUNT(*) FROM ({base}){where_sql}", params
    ).fetchone()[0]


def _latest_capture_path(conn, target_id, snapshot):
    """The endpoint path of the most recently observed capture for this exact
    (target_id, snapshot) - the same tie-break inventory.py's own dedup uses
    (latest observed_at wins) - so a 22-port host that reduces to 22
    identical mcp_state/resolution_status enum pairs still shows a real,
    per-port distinguishing detail instead of the same two words 22 times."""
    row = conn.execute(
        "SELECT final_path FROM captures WHERE target_id = ? AND snapshot = ? "
        "ORDER BY observed_at DESC LIMIT 1",
        (target_id, snapshot),
    ).fetchone()
    return row[0] if row else None


def port_rows(conn, host):
    """One row per port for a single host, from the port grain
    (`inventory_derived`) - what a row expands to. Each row carries the
    outcome (`resolution_status`), the protocol version negotiated
    (`protocol_version`) and the endpoint path actually probed
    (`endpoint_path`, from `captures`) - the three fields that vary port to
    port even when `mcp_state` does not (D31). RV09: also its OWN
    `takeover_code` (the same five-state CASE the host row uses, evaluated
    per port rather than off the host's independently-ranked verdict) - the
    row expansion is where a host-grain takeover verdict's real, per-port
    evidence becomes visible."""
    cur = conn.execute(
        "SELECT port, mcp_state, resolution_status, protocol_version, "
        f"target_id, snapshot, {_TAKEOVER_CASE_SQL} AS takeover_code "
        "FROM inventory_derived WHERE host = ? ORDER BY port",
        (host,),
    )
    columns = [d[0] for d in cur.description]
    rows = [dict(zip(columns, r)) for r in cur.fetchall()]
    for row in rows:
        row["endpoint_path"] = _latest_capture_path(conn, row["target_id"], row["snapshot"])
    return rows


def takeover_cell(takeover_code):
    return TAKEOVER_LABELS[takeover_code]


def takeover_cell_html(takeover_code, takeover_port=None, port=None, verdict_review=None):
    """D42: the mockup's own targets table pills exactly ONE of the five
    takeover states - `takeoverable` (red, the actionable one) - and the
    `kind=ip` fragment inside the n/a cell (grey); the other three states
    (`not_takeoverable` / `never_checked` / `not_dark`) render as bare
    muted text, so `takeoverable` is never visually indistinguishable from
    `not_dark` the way it was before this story (both plain grey text in
    the same column).

    RV09: `takeover_port`/`port` are given only so a real verdict (the two
    codes above) can say WHICH port it came from when that differs from the
    port the rest of the row (mcp_confidence/mcp_state) represents - the
    row's takeover verdict is a per-host maximum, not necessarily read off
    the same port as its state, and a reader must be able to tell.

    RV23: stage 4 sets `takeoverable=False` on a row it deferred exactly as
    it does on a row it genuinely judged not-takeoverable (`_REVIEW_VERDICT`),
    so both land in the `not_takeoverable` branch above and were, before this,
    visually identical. `verdict_review` breaks that tie on the row itself -
    not only in the filter - so "judged, not takeoverable" never silently
    stands in for "stage 4 had no basis to judge at all"."""
    port_note = (
        f' <span class="n">(port {takeover_port})</span>'
        if takeover_port is not None and takeover_port != port else ""
    )
    if takeover_code == "takeoverable":
        return f'<td><span class="pill r">takeoverable</span>{port_note}</td>'
    if takeover_code == "ip_na":
        return '<td class="gloss">n/a — <span class="pill m">kind=ip</span></td>'
    if takeover_code == "not_takeoverable":
        review_note = (
            ' <span class="pill m">deferred</span>' if verdict_review == 1 else ""
        )
        return f'<td class="gloss">{_e(TAKEOVER_LABELS[takeover_code])}{port_note}{review_note}</td>'
    return f'<td class="gloss">{_e(TAKEOVER_LABELS[takeover_code])}</td>'


def _assert_five_states_partition(codes):
    """Same style as derive.assert_partitions: raise loudly, naming the gap,
    rather than let an unknown code or an uncovered row disappear into a
    silently-wrong count (D37 requirement 3)."""
    total = len(codes)
    counts = {}
    for code in codes:
        if code not in TAKEOVER_LABELS:
            raise AssertionError(f"takeover_code value outside the five known states: {code!r}")
        counts[code] = counts.get(code, 0) + 1
    bucket_total = sum(counts.values())
    if bucket_total != total:
        raise AssertionError(f"takeover states sum to {bucket_total}, not the row count {total}: {counts}")
    return counts


def assert_takeover_partition(conn):
    """The five takeover states partition every host-grain row - checked
    against the real host-grain union, not a synthetic table."""
    rows = conn.execute(f"SELECT takeover_code FROM ({_select_sql()})").fetchall()
    return _assert_five_states_partition([r[0] for r in rows])


def _minute_precision(iso_value):
    """'2026-08-12T18:14:12+00:00' -> '2026-08-12 18:14' (D30, per the
    mockup). derive.py's strftime already normalises last_seen_live to this
    exact canonical shape, so slicing off seconds/offset and swapping the
    separator is safe - no parsing needed."""
    return iso_value[:16].replace("T", " ")


def _bare_date(iso_value):
    """'2026-08-17T00:00:00Z' -> '2026-08-17' (D30: checked_at renders as a
    bare date). ISO 8601 always opens with the date, whatever comes after -
    unlike last_seen_live, checked_at is upstream-owned (verdicts.json) and
    not run through derive.py's normalisation, so this slices rather than
    assumes a canonical suffix."""
    return iso_value[:10] if iso_value else None


def last_seen_cell(last_seen_live, last_seen_live_reason):
    """A NULL last_seen_live always renders its reason code - 'never seen
    live by us' is a first-class value, never a blank cell."""
    if last_seen_live is not None:
        return _minute_precision(last_seen_live)
    return f"never — {last_seen_live_reason}" if last_seen_live_reason else "never"


def parse_query_string(query_string):
    """URL query string -> a plain filters dict (plus 'page'/'expand' handled
    by the caller) - the inverse of `filters_to_query_string`, so a filter
    state round-trips through a real URL with no hidden client state."""
    pairs = parse_qsl(query_string, keep_blank_values=False)
    return dict(pairs)


def _parse_query_string_with_multi(query_string):
    """RV10: like `parse_query_string`, but a repeated key on one of
    `MULTI_SELECT_KEYS` is collected into a tuple of every value given, in
    order, instead of being collapsed to its last occurrence. Every other
    key keeps `parse_query_string`'s plain single-value behaviour - only
    mcp_state/takeover/arm are multi-select."""
    pairs = parse_qsl(query_string, keep_blank_values=False)
    single = {}
    multi = {key: [] for key in MULTI_SELECT_KEYS}
    for key, value in pairs:
        if key in MULTI_SELECT_KEYS:
            multi[key].append(value)
        else:
            single[key] = value
    return single, {key: tuple(values) for key, values in multi.items()}


def filters_to_query_string(params):
    """Plain dict -> a URL query string, dropping empty values so 'any' never
    appears as a literal query param. `doseq=True` so a tuple value (RV10's
    multi-select axes) serialises as one repeated `key=value` pair per
    element rather than `str(tuple(...))` - it leaves a plain string value
    untouched (urlencode treats str/bytes as scalars even under doseq)."""
    return urlencode({k: v for k, v in params.items() if v}, doseq=True)


# --- rendering ---------------------------------------------------------------

def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


_MCP_CONFIDENCE_OPTIONS = ("CONFIRMED", "PROBABLE", "INDICATED", "NONE")
# RV08: mcp_state replaces the Access column/filter (mcp_confidence stays -
# it is the coarse view a reader sorts and scans by). `derive.STATE_GLOSS`
# already lists T12's full 11-state taxonomy in one fixed order shared with
# the port-expand rows below - reused here rather than re-listed, so a state
# added there is automatically a selectable filter value here too.
_MCP_STATE_OPTIONS = tuple(derive.STATE_GLOSS)
# D57: PROBE/SEED alone left the NULL-source rows (last_seen_live_reason
# named, no date at all) with no way to select them - this axis was short
# of the full inventory by exactly that count. ABSENT is handled the same
# way access's is: NULL, not a literal value to equality-match.
_LAST_SEEN_SOURCE_OPTIONS = ("PROBE", "SEED", "ABSENT")
_TAKEOVER_OPTIONS = tuple(TAKEOVER_LABELS.items())
_KIND_OPTIONS = ("name", "ip")


def _last_seen_live_options(freeze_date):
    """The census is frozen, so 'last 24h' / 'last 3 days' relative to the
    wall clock is a lie the day after this page ships (D30) - label the
    option against the census's own freeze date instead, so it reads as
    'the 24h before this data was taken', never 'since you loaded the page'.
    `freeze_date` is a bare date string, e.g. from `census_now(conn).date()`.
    """
    return (
        ("24h", f"last 24h before the {freeze_date} freeze"),
        ("3d", f"last 3 days before the {freeze_date} freeze"),
        ("older", f"more than {_LAST_SEEN_LIVE_WIDEST_DAYS} days before the {freeze_date} freeze"),
        ("never", "never seen live by us"),
    )


# D32: name-grain (`inventory_host_derived`) UNION ALL IP-grain
# (`inventory_ip_host_derived`) restricted to the two plain columns a
# filter dropdown needs - cheap (no CASE re-evaluation, unlike `_select_sql()`)
# and, unlike the name-only default below, visible to a value that occurs
# only among IP-keyed rows.
_FILTER_UNION_SOURCE = (
    "(SELECT arm, snapshot FROM inventory_host_derived "
    "UNION ALL SELECT arm, snapshot FROM inventory_ip_host_derived)"
)


# D56: reuses `_select_sql()` (rather than its own hand-rolled union) so
# `takeover_code` is computed by the exact same CASE the Takeover column
# renders - the caveat can then split its "blank" bucket along the column's
# own five states instead of collapsing three of them ('not_dark',
# 'never_checked', 'ip_na') into a single "(not dark)" label that was true
# for only one of the three.
CHECKED_AT_COVERAGE_SQL = f"""
SELECT count(*), count(checked_at),
    count(CASE WHEN takeover_code = 'not_dark' AND checked_at IS NULL THEN 1 END),
    count(CASE WHEN takeover_code = 'never_checked' AND checked_at IS NULL THEN 1 END),
    count(CASE WHEN takeover_code = 'ip_na' AND checked_at IS NULL THEN 1 END),
    count(CASE WHEN takeover_code IN ('takeoverable', 'not_takeoverable') AND checked_at IS NULL THEN 1 END)
FROM ({_select_sql()})
""".strip()


def _checked_at_caveat(conn):
    """D46: the Checked column renders '-' for every blank cell with no
    stated reason, unlike every other empty-by-construction column on this
    table. D56: a blank used to be described as one of two things - "never
    in scope" (not dark) or "unstamped" (verdicted, checked_at not landed
    yet) - but "never in scope" was quietly standing in for THREE of the
    Takeover column's own five states: a live host truly out of scope
    ('not_dark'), a still wide-dark host stage 4 has not judged at all yet
    ('never_checked' - a coverage gap, not a scope decision), and an
    IP-keyed row that is never in scope for a domain verdict by construction
    ('ip_na'). Every bucket here is named the way the column itself names
    it, computed over the whole census (never hardcoded), so this stays
    honest as more runs land the field."""
    (total, present, not_dark_blank, never_checked_blank, ip_na_blank,
     unstamped) = conn.execute(CHECKED_AT_COVERAGE_SQL).fetchone()
    if present == total:
        return ""
    bucket_count = sum(
        1 for n in (not_dark_blank, never_checked_blank, ip_na_blank, unstamped) if n
    )
    number_word = ("zero", "one", "two", "three", "four")[bucket_count]
    parts = [
        f"<b>Checked is blank for {total - present:,} of {total:,} rows, "
        "counted across the whole census and not scoped to the filter above, "
        f"for up to {number_word} different reasons - matching the Takeover "
        "column's own states.</b>"
    ]
    if not_dark_blank:
        parts.append(
            f"{not_dark_blank:,} were never in scope for a stage-4 verdict at all "
            "(the Takeover column reads “not dark”)."
        )
    if never_checked_blank:
        parts.append(
            f"{never_checked_blank:,} are still wide-dark and have not been judged "
            "by stage 4 at all yet (the Takeover column reads “never "
            "checked”)."
        )
    if ip_na_blank:
        parts.append(
            f"{ip_na_blank:,} are IP-keyed rows, out of scope for a domain "
            "takeover verdict by construction (the Takeover column reads "
            "“n/a — kind=ip”)."
        )
    if unstamped:
        parts.append(
            f"The remaining {unstamped:,} DO carry a stage-4 verdict, but its "
            "checked_at hasn't landed in this census's 04_verdicts.json upstream "
            "yet."
        )
    return " ".join(parts)


# D47: the wide-dark set (NO_DNS/DANGLING_CNAME/DEAD_A_RECORD - the same
# list _TAKEOVER_CASE_SQL and retractions.py both read `resolution_status`
# against), at its true grain over `inventory` (one row per port), against
# how much of it this table's host-grain rollup (`inventory_host_derived`)
# can actually show as dark. The rollup keeps ONE row per host, the port
# picked by mcp_state STRENGTH - a ranking about which port answered MCP
# most convincingly, with no relationship to which port is the dark one. A
# host dark on a losing port but alive on the port that wins the rollup
# reads live here, with no way for a Takeover filter on this table to ever
# catch it - this is the funnel's own "dark population cannot be inspected
# anywhere" gap.
DARK_REACHABILITY_SQL = """
WITH port_dark AS (
    SELECT DISTINCT host FROM inventory
    WHERE kind != 'ip' AND resolution_status IN ('NO_DNS', 'DANGLING_CNAME', 'DEAD_A_RECORD')
),
host_grain_dark AS (
    SELECT DISTINCT host FROM inventory_host_derived
    WHERE resolution_status IN ('NO_DNS', 'DANGLING_CNAME', 'DEAD_A_RECORD')
)
SELECT (SELECT count(*) FROM port_dark) AS wide_dark_names,
       (SELECT count(*) FROM port_dark WHERE host IN (SELECT host FROM host_grain_dark)) AS reachable
""".strip()


def _dark_reachability(conn):
    """{wide_dark_names, reachable, hidden} - see DARK_REACHABILITY_SQL."""
    wide_dark_names, reachable = conn.execute(DARK_REACHABILITY_SQL).fetchone()
    return {
        "wide_dark_names": wide_dark_names, "reachable": reachable,
        "hidden": wide_dark_names - reachable,
    }


def _dark_reachability_caveat(conn):
    """Computed, never hardcoded (same rule D46's _checked_at_caveat
    follows), so this stays honest as the census grows.
    Empty when every wide-dark name is reachable (a rollup with no
    multi-port dark/alive split anywhere in it).

    D92: used to end with "expand the row to see the dark port's own
    resolution_status directly" - true only for a name you already know by
    name; the 41,584-row table offered no axis that could ever surface one
    of the `hidden` names on its own. `?dark_reach=hidden` (see
    _HIDDEN_DARK_WHERE) now selects exactly this set, so the hand-off names
    a filter a reader can actually apply instead of an action that
    presupposes they already found the row."""
    stats = _dark_reachability(conn)
    if stats["hidden"] == 0:
        return ""
    return (
        f"<b>This table can only show {stats['reachable']:,} of the funnel's "
        f"{stats['wide_dark_names']:,} wide-dark names as dark.</b> The other "
        f"{stats['hidden']:,} are dark on a port that lost this table's host-grain "
        "rollup to a live port on the same host, so their Takeover/resolution "
        'state here reads live instead — filter <a href="/targets?dark_reach=hidden">'
        "Dark reachability = hidden by rollup</a> to list exactly those "
        f"{stats['hidden']:,} names, then expand a row to see the dark port's own "
        "resolution_status directly."
    )


def _distinct(conn, expr, source="inventory_host_derived"):
    rows = conn.execute(
        f"SELECT DISTINCT {expr} FROM {source} WHERE {expr} IS NOT NULL ORDER BY {expr}"
    ).fetchall()
    return [r[0] for r in rows]


def _apply_axis_suppression(filters, key, values, label, fallback):
    """RV03: general rule for any axis whose options are the DB's OWN
    current distinct values (arm/snapshot - never the fixed
    enum lists like domain_class/paas_zone/mcp_confidence, which render
    every option unconditionally by design, D32) - a loaded population
    holding fewer than two distinct values cannot narrow the result set,
    so the control must not render at all, and stays that way with zero
    code change here if a future arm changes the count. When suppressed,
    any value still arriving for it in the query string (a stale bookmark)
    is dropped and reported by name, the same way an unrecognised value
    already is - never silently applied.

    Returns (renders, note): `renders` is False when the axis must not be
    drawn; `filters[key]` is always left safe to pass to `_apply_filters`.
    """
    if len(set(values)) >= 2:
        filters[key], note = _validate_choice(filters[key], tuple(values), label, fallback)
        return True, note
    raw = filters[key]
    filters[key] = ""
    if raw:
        return False, (
            f"{label} has fewer than 2 distinct values loaded - its filter is "
            f"hidden, so {raw!r} was dropped."
        )
    return False, None


def _apply_axis_suppression_multi(filters, key, values, label, fallback):
    """RV10 + RV03: the multi-select form of `_apply_axis_suppression` -
    `arm` is both data-driven (its options are the DB's own current
    distinct values) and, per this story, multi-select. Same suppression
    rule as the single-value version: fewer than 2 distinct values loaded
    means the control cannot narrow anything and must not render, with any
    stale query-string value(s) for it dropped and named, plural-safe,
    rather than silently applied."""
    if len(set(values)) >= 2:
        filters[key], note = _validate_choices(filters[key], tuple(values), label, fallback)
        return True, note
    raw = filters[key]
    filters[key] = ()
    if raw:
        names = ", ".join(repr(v) for v in raw)
        verb = "was" if len(raw) == 1 else "were"
        return False, (
            f"{label} has fewer than 2 distinct values loaded - its filter is "
            f"hidden, so {names} {verb} dropped."
        )
    return False, None


def _select_field(name, options, current, label):
    opts = ['<option value="">any</option>']
    for value, text in options:
        selected = " selected" if value == current else ""
        opts.append(f'<option value="{_e(value)}"{selected}>{_e(text)}</option>')
    return f'<label>{_e(label)}<select name="{name}">{"".join(opts)}</select></label>'


def _clear_axis_href(persisted, key, page_size):
    """RV31: the query string for "every currently active filter except
    `key`, at the current page_size, back to page 1" - the href behind a
    multi-select axis's "clear" link. Reuses `filters_to_query_string`'s own
    empty-value dropping, so simply omitting `key` from the dict is enough;
    no page is included, matching the Apply button's own behaviour (there is
    no hidden `page` field in the form either, so a submit already resets to
    page 1)."""
    remaining = {k: v for k, v in persisted.items() if k != key}
    return filters_to_query_string({**remaining, "page_size": str(page_size)})


def _checkbox_group_multi(name, options, current_values, label, clear_href=None):
    """RV31: replaces `_select_field_multi`'s native `<select multiple>` - a
    16-line grey list box with no visible indication of what is selected or
    that ctrl-click is the gesture to pick more than one. A checkbox shows
    its own selected state directly, with nothing to scan. Each checked box
    still serialises as its own `name=value` pair on submit, exactly what a
    `<select multiple>` produced - `_parse_query_string_with_multi` reads
    back the identical tuple either way, so the "filtered view is a URL"
    contract (this module's docstring) is unchanged, only the control's
    markup is. `clear_href`, given whenever this axis currently has a
    selection, is a plain link (no script) to the same view with only this
    axis's values dropped - the one-action affordance ctrl-click-every-item
    never had."""
    current = set(current_values)
    boxes = [
        f'<label class="cb"><input type="checkbox" name="{name}" value="{_e(value)}"'
        f'{" checked" if value in current else ""}> {_e(text)}</label>'
        for value, text in options
    ]
    clear = (
        f' <a class="clear" href="?{clear_href}">clear</a>'
        if clear_href is not None and current else ""
    )
    return (
        f'<fieldset class="cbgroup"><legend>{_e(label)}{clear}</legend>'
        + "".join(boxes) + "</fieldset>"
    )


# D57: a bare `int(raw)` accepts Python-only int syntax the UI can never
# emit - '5_0' (digit-group underscores) -> 50, Arabic-Indic and other
# Unicode decimal digits (int() converts any Nd-category codepoint), and a
# leading '+' - while still (correctly) rejecting '1.5' and '0x10'. `[0-9]`
# is the literal ASCII range, never `\d`'s Unicode digit class, so this
# accepts exactly what an HTML form/URL can produce: an optional '-' (kept
# so an out-of-range negative page still gets the "out of range" note below,
# not "isn't a number") followed by one or more ASCII digits.
_PAGE_RE = re.compile(r"^-?[0-9]+$")


def _parse_page(raw):
    """Coerce the `page` query param defensively: anything that isn't a
    positive int (missing, 'abc', '-1', '3.5') falls back to page 1 rather
    than raising - a malformed query string must render a page, not drop
    the connection. Returns (page, note) where `note` is a human-readable
    string when the raw value was rejected, else None."""
    if raw is None:
        return 1, None
    if not _PAGE_RE.match(raw):
        return 1, f"page {raw!r} isn't a number — showing page 1."
    page = int(raw)
    if page < 1 or page > MAX_SAFE_PAGE:
        return 1, f"page {page} is out of range — showing page 1."
    return page, None


def _parse_paas_zone(raw):
    """Coerce the `paas_zone` query param defensively, the same way
    `_parse_page`/`_parse_page_size` do. The filter control is now a
    `<select>` over `classify.PAAS_ZONES` (D36), so the UI itself can't
    produce a typo - but a stale bookmark or a hand-edited URL still can,
    and this table's own rule is that a zero means the census never
    looked there. A value outside the fixed watchlist must say so and drop
    the filter, never apply it and render a silent zero for a reason that
    is actually a typo."""
    if not raw:
        return "", None
    if raw in classify.PAAS_ZONES:
        return raw, None
    return "", f"{raw!r} isn't a known PaaS zone — showing all zones."


def _validate_choice(raw, valid_values, label, fallback):
    """D54: the general form of `_parse_paas_zone` - every enum filter must
    reject a value outside its own known set the same way (drop the filter,
    say so, never apply it and render a silent zero for what is actually a
    typo). `valid_values` may be a static tuple or a set computed fresh from
    the DB (arm/snapshot) - either way this never queries itself,
    so it stays as cheap as the caller's own lookup."""
    if not raw:
        return "", None
    if raw in valid_values:
        return raw, None
    return "", f"{raw!r} isn't a known {label} — showing {fallback}."


def _validate_choices(raw_values, valid_values, label, fallback):
    """RV10: the multi-select form of `_validate_choice`. Every value in
    `raw_values` is checked independently; every value that fails is
    reported BY NAME, not just the first - a two-value drop must name both
    (the requirement's own AC3), not read as if only one value had been
    given. `kept` (a tuple, possibly empty) is what actually filters;
    `fallback` is only quoted when NOTHING survives, since a partial drop
    still narrows on the values that did validate."""
    valid_set = set(valid_values)
    kept = tuple(v for v in raw_values if v in valid_set)
    dropped = [v for v in raw_values if v not in valid_set]
    if not dropped:
        return kept, None
    names = ", ".join(repr(d) for d in dropped)
    verb_clause = f"isn't a known {label}" if len(dropped) == 1 else f"aren't known {label} values"
    if kept:
        tail = f"still filtering on {', '.join(repr(k) for k in kept)}"
    else:
        tail = f"showing {fallback}"
    return kept, f"{names} {verb_clause} — {tail}."


def _validate_host(raw):
    """D54: a NUL byte truncates a C-level LIKE pattern mid-string, so a
    search for "a\\x00zzzzz" silently ran (and counted) the query for "a%"
    instead - and the raw byte was echoed straight into the `value="..."`
    attribute. Reject it outright rather than let either happen."""
    if raw and "\x00" in raw:
        return "", "the host search value contains a NUL byte — dropped from the filter."
    return raw, None


def _parse_page_size(raw, default):
    """Coerce the `page_size` query param defensively, the same way
    `_parse_page` does - anything non-numeric falls back to `default`, and
    anything outside [MIN_PAGE_SIZE, MAX_PAGE_SIZE] clamps to the nearer
    bound rather than letting a page_size=100000 ship the whole table.

    D83: this used to do a bare `int(raw)`, which - like `_parse_page`
    before D57 - accepts digit-group underscores ('5_0' -> 50), any Unicode
    decimal digit, and a leading '+', none of which an HTML form or a typed
    URL can ever emit. Reuse `_PAGE_RE` (ASCII digits only) so both page
    params are validated against the same syntax."""
    if raw is None:
        return default, None
    if not _PAGE_RE.match(raw):
        return default, f"page_size {raw!r} isn't a number — showing {default}."
    size = int(raw)
    clamped = max(MIN_PAGE_SIZE, min(MAX_PAGE_SIZE, size))
    if clamped != size:
        return clamped, (
            f"page_size {size} is out of range ({MIN_PAGE_SIZE}-{MAX_PAGE_SIZE}) "
            f"— showing {clamped}."
        )
    return size, None


def _active_filters_description(persisted):
    """Human-readable list of the filters actually applied - what an empty
    result set names as the reason, so "nothing matches" is always paired
    with the combination that produced it rather than left for the reader
    to reconstruct from the (possibly long) query string."""
    if not persisted:
        return "no filter"
    parts = []
    for key, value in persisted.items():
        if key == "host":
            parts.append(f"host contains {value!r}")
        elif isinstance(value, tuple):
            # RV10: a multi-select axis reasons about the selected SET, not
            # a single value. A one-value selection still reads as the
            # familiar "key=value" (identical to the pre-RV10, single-select
            # rendering); two or more use "in (A, B)" so a multi-value
            # selection never reads as if only one value were active.
            if len(value) == 1:
                parts.append(f"{key}={value[0]}")
            else:
                parts.append(f"{key} in ({', '.join(value)})")
        else:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _nav_query_string(persisted, page_size, page):
    """A prev/next/toggle link's query string - every active filter, the
    current page_size, and the target page. Always explicit about
    page_size (never omitted) so a link built while viewing page_size=100
    doesn't silently reset the next page back to the 50-row default."""
    return filters_to_query_string({**persisted, "page": str(page), "page_size": str(page_size)})


def build_payload(conn, query_string, page_size=DEFAULT_PAGE_SIZE, now=None):
    """RV13: every value `render_payload` needs to build the exact `<section
    id="targets">` HTML `render_body` has always produced - the filter state
    in force, each axis's available options (already respecting RV03's
    fewer-than-two-values suppression and RV10's multi-select), the page's
    rows at their rollup-chosen values, and the expansion rows for any
    expanded host - so a client holding this dict could render the page
    without a second query (AC1). `filter_options` carries a key for an axis
    ONLY when that axis actually renders; a suppressed axis (arm/snapshot/
    review with fewer than 2 distinct values loaded) is simply absent from
    the dict, never present with an empty/placeholder list (AC4).

    Every DB read this page needs happens here - `render_payload` takes no
    connection at all, so `render_body` is exactly `render_payload(
    build_payload(conn, query_string, page_size, now))`."""
    params, multi_params = _parse_query_string_with_multi(query_string)
    page, page_note = _parse_page(params.get("page"))
    page_size, size_note = _parse_page_size(params.get("page_size"), page_size)
    expanded = {h for h in (params.get("expand") or "").split(",") if h}
    filters = {k: params.get(k, "") for k in FILTER_KEYS if k not in MULTI_SELECT_KEYS}
    for key in MULTI_SELECT_KEYS:
        filters[key] = multi_params[key]

    resolved_now = _parse_now(now) if now is not None else census_now(conn)

    arm_values = _distinct(conn, "arm", source=_FILTER_UNION_SOURCE)
    snapshot_values = _distinct(conn, "snapshot", source=_FILTER_UNION_SOURCE)
    review_values = _review_state_values(conn)
    # D32: was `SELECT DISTINCT domain_class FROM ({_select_sql()})` - 9.7s of
    # a 9.81s render, re-evaluating the classify.domain_class CASE per row to
    # rediscover five values that are statically fixed. classify.DOMAIN_CLASSES
    # is that same fixed set, in the same branch order.
    domain_class_values = classify.DOMAIN_CLASSES

    # D54: every enum filter validated the same way `_parse_paas_zone`
    # already validated its own - drop the value and say so rather than let
    # a typo silently apply as a WHERE clause nothing matches (or, for
    # last_seen_live specifically, silently apply as NO where clause at
    # all - see the module docstring on _validate_choice). Static option
    # tuples validate against themselves; arm/snapshot validate against the
    # DB's own current distinct values, so a filter option this page never
    # offers can never be "valid" either.
    filters["mcp_confidence"], mcp_confidence_note = _validate_choice(
        filters["mcp_confidence"], _MCP_CONFIDENCE_OPTIONS, "MCP confidence value", "all confidence levels")
    # RV10: multi-select - every given value validated independently, all
    # dropped values named together (never just the first).
    filters["mcp_state"], mcp_state_note = _validate_choices(
        filters["mcp_state"], _MCP_STATE_OPTIONS, "mcp_state value", "all mcp states")
    filters["last_seen_source"], last_seen_source_note = _validate_choice(
        filters["last_seen_source"], _LAST_SEEN_SOURCE_OPTIONS, "last-seen source", "all sources")
    filters["takeover"], takeover_note = _validate_choices(
        filters["takeover"], tuple(TAKEOVER_LABELS), "takeover state", "all takeover states")
    arm_renders, arm_note = _apply_axis_suppression_multi(
        filters, "arm", arm_values, "arm", "all arms")
    snapshot_renders, snapshot_note = _apply_axis_suppression(
        filters, "snapshot", snapshot_values, "snapshot", "all snapshots")
    filters["domain_class"], domain_class_note = _validate_choice(
        filters["domain_class"], domain_class_values, "domain class", "all domain classes")
    filters["kind"], kind_note = _validate_choice(
        filters["kind"], _KIND_OPTIONS, "kind", "all kinds")
    filters["last_seen_live"], last_seen_live_note = _validate_choice(
        filters["last_seen_live"], tuple(_LAST_SEEN_LIVE_RANGES) + ("older", "never"),
        "last-seen-live range", "all dates")
    filters["paas_zone"], zone_note = _parse_paas_zone(filters["paas_zone"])
    filters["host"], host_note = _validate_host(filters["host"])
    filters["dark_reach"], dark_reach_note = _validate_choice(
        filters["dark_reach"], tuple(v for v, _ in _DARK_REACH_OPTIONS),
        "dark reachability value", "all rows")
    # RV23: same RV03 data-driven suppression as arm/snapshot - a census
    # where stage 4 has never judged a single row (every value out_of_scope)
    # cannot narrow anything on this axis.
    review_renders, review_note = _apply_axis_suppression(
        filters, "review", review_values, "review state", "all rows")

    rows, total = query_targets(conn, filters, page=page, page_size=page_size, now=resolved_now)
    port_total = probe_target_total(conn, filters, resolved_now)
    orphans_hidden = probe_target_orphans_and_hidden(conn, filters, resolved_now)

    # D109: `expand` was the one query param never validated against
    # anything - an unknown value rode along into every row's toggle link
    # (D54's own rule, restated at the persisted-filter comment above: a
    # rejected value must not survive into a link a reader would re-follow).
    page_hosts = {row["host"] for row in rows}
    rejected_expand = sorted(h for h in expanded if h not in page_hosts)
    expanded &= page_hosts
    expand_note = (
        f"expand={','.join(rejected_expand)!r} isn't a host on this page — dropped."
        if rejected_expand else None
    )
    # RV13 AC1: the expansion rows for every currently-expanded host, so a
    # client can render an expanded row without a second query.
    expansion_rows = {host: port_rows(conn, host) for host in expanded}

    def _opt_pairs(values):
        return [(v, v) for v in values]

    # RV13 AC4: a key is present here ONLY for an axis that actually
    # renders - `arm`/`snapshot`/`review` are added below, conditionally, so
    # a suppressed axis never appears with an empty list.
    filter_options = {
        "mcp_confidence": _opt_pairs(_MCP_CONFIDENCE_OPTIONS),
        # RV10: multi-select - mcp_state/takeover/arm only, per the user's
        # decision; every other axis on this form stays single-select.
        "mcp_state": _opt_pairs(_MCP_STATE_OPTIONS),
        "last_seen_live": _last_seen_live_options(resolved_now.date().isoformat()),
        "last_seen_source": _opt_pairs(_LAST_SEEN_SOURCE_OPTIONS),
        "takeover": _TAKEOVER_OPTIONS,
        "domain_class": _opt_pairs(domain_class_values),
        "kind": _opt_pairs(_KIND_OPTIONS),
        # D36: a free-text zone box returned a silent zero on any typo/case
        # mismatch ("Workers.dev") - against this page's own rule that a zero
        # means the census never looked. A select over the fixed watchlist
        # can't be typed wrong.
        "paas_zone": _opt_pairs(sorted(classify.PAAS_ZONES)),
        "dark_reach": _DARK_REACH_OPTIONS,
    }
    # RV03: rendered only when the axis actually holds >=2 distinct
    # values on this census - see _apply_axis_suppression(_multi).
    if arm_renders:
        filter_options["arm"] = _opt_pairs(arm_values)
    if snapshot_renders:
        filter_options["snapshot"] = _opt_pairs(snapshot_values)
    # RV23: rendered only when stage 4 has judged at least one row on
    # this census (>=2 distinct states, RV03) - see _review_state_values.
    if review_renders:
        filter_options["review"] = _ordered_review_options(review_values)

    # From the VALIDATED `filters` (not raw `params`) - a rejected paas_zone
    # value must not survive into the pager/expand links, or a reader
    # paging forward would silently re-apply the very typo just flagged.
    persisted = {k: v for k, v in filters.items() if k in FILTER_KEYS and v}

    notes = [n for n in (
        page_note, size_note, zone_note, host_note,
        mcp_confidence_note, mcp_state_note, last_seen_source_note, takeover_note,
        arm_note, snapshot_note, domain_class_note, kind_note,
        last_seen_live_note, dark_reach_note, expand_note, review_note,
    ) if n]

    ip_summary = ip_keyed_summary(conn)
    empty_date_caveat_html = _EMPTY_DATE_CAVEAT.format(
        ip_total=f'{ip_summary["total"]:,}',
        ip_mcp_positive=f'{ip_summary["mcp_positive"]:,}',
        ip_open=f'{ip_summary["open_count"]:,}',
        reason=inventory.IP_EXCLUSION_REASON,
        view_clause=_ip_view_clause(_ip_rows_surviving_filter(conn, filters, resolved_now)),
    )
    checked_at_caveat_html = _checked_at_caveat(conn)
    dark_reachability_caveat_html = _dark_reachability_caveat(conn)
    ip_summary_details_html = (
        "<details><summary>show the query</summary><pre>"
        f"{_e(IP_KEYED_SUMMARY_SQL)}</pre></details>"
    )
    ip_followups_html = cards.followups_html(
        IP_KEYED_BY_SNAPSHOT_SQL,
        [f'Which snapshots contributed the {ip_summary["total"]:,} IP-keyed rows?'],
    )

    return {
        "filters": filters,
        "persisted": persisted,
        "filter_options": filter_options,
        "axis_renders": {"arm": arm_renders, "snapshot": snapshot_renders, "review": review_renders},
        "page": page, "page_size": page_size, "now": resolved_now,
        "rows": rows, "total": total, "port_total": port_total,
        "orphans_hidden": orphans_hidden,
        "expanded": expanded, "expansion_rows": expansion_rows,
        "notes": notes,
        "ip_summary": ip_summary,
        "empty_date_caveat_html": empty_date_caveat_html,
        "ip_summary_details_html": ip_summary_details_html,
        "checked_at_caveat_html": checked_at_caveat_html,
        "dark_reachability_caveat_html": dark_reachability_caveat_html,
        "ip_followups_html": ip_followups_html,
    }


def render_body(conn, query_string, page_size=DEFAULT_PAGE_SIZE, now=None):
    """`render_payload(build_payload(...))` - see there for what each half
    owns. Kept as the entry point `server.py` calls so the route is
    unaffected by the RV13 split."""
    return render_payload(build_payload(conn, query_string, page_size, now))


def render_payload(payload_):
    """Consumes `build_payload`'s already-queried values to build the exact
    same `<section id="targets">` HTML `render_body` always has. Takes no
    connection - every fact it needs is already in `payload_`."""
    filters = payload_["filters"]
    filter_options = payload_["filter_options"]
    axis_renders = payload_["axis_renders"]
    page, page_size = payload_["page"], payload_["page_size"]
    rows, total, port_total = payload_["rows"], payload_["total"], payload_["port_total"]
    orphans_hidden = payload_["orphans_hidden"]
    expanded, expansion_rows = payload_["expanded"], payload_["expansion_rows"]
    persisted = payload_["persisted"]

    filter_html = "".join([
        _select_field("mcp_confidence", filter_options["mcp_confidence"], filters["mcp_confidence"], "MCP confidence"),
        _checkbox_group_multi(
            "mcp_state", filter_options["mcp_state"], filters["mcp_state"], "MCP state",
            clear_href=_clear_axis_href(persisted, "mcp_state", page_size),
        ),
        _select_field("last_seen_live", filter_options["last_seen_live"], filters["last_seen_live"], "Last seen live"),
        _select_field("last_seen_source", filter_options["last_seen_source"], filters["last_seen_source"], "Last seen source"),
        _checkbox_group_multi(
            "takeover", filter_options["takeover"], filters["takeover"], "Takeover",
            clear_href=_clear_axis_href(persisted, "takeover", page_size),
        ),
        # RV03: rendered only when the axis actually holds >=2 distinct
        # values on this census - see build_payload's `axis_renders`.
        _checkbox_group_multi(
            "arm", filter_options.get("arm", ()), filters["arm"], "Arm",
            clear_href=_clear_axis_href(persisted, "arm", page_size),
        ) if axis_renders["arm"] else "",
        _select_field("snapshot", filter_options.get("snapshot", ()), filters["snapshot"], "Snapshot") if axis_renders["snapshot"] else "",
        _select_field("domain_class", filter_options["domain_class"], filters["domain_class"], "Domain class"),
        _select_field("kind", filter_options["kind"], filters["kind"], "Kind"),
        _select_field("paas_zone", filter_options["paas_zone"], filters["paas_zone"], "Zone"),
        _select_field("dark_reach", filter_options["dark_reach"], filters["dark_reach"], "Dark reachability"),
        _select_field("review", filter_options.get("review", ()), filters["review"], "Review") if axis_renders["review"] else "",
        f'<label>Host contains<input name="host" value="{_e(filters["host"])}" placeholder="e.g. herenow"></label>',
        '<label>Rows per page<input type="number" name="page_size" '
        f'min="{MIN_PAGE_SIZE}" max="{MAX_PAGE_SIZE}" value="{page_size}"></label>',
        '<button type="submit">Apply</button>',
    ])

    # D36: "enum values get a human gloss on first use" (DASHBOARD.md's card
    # style rule) - one seen-set per axis, scoped to this single render, so
    # the gloss appears once per axis rather than once per row.
    seen_confidence, seen_state, seen_resolution = set(), set(), set()

    body_rows = []
    for idx, row in enumerate(rows):
        host = row["host"]
        # RV28: a stable, page-scoped fragment anchor so the expand/collapse
        # link can return the reader to the row they clicked instead of the
        # top of the reloaded page. Positional (not host-derived) so it needs
        # no escaping for use inside a URL fragment.
        row_id = f"t-row-{idx}"
        if host in expanded:
            still_expanded = expanded - {host}
            arrow, exp_val, exp_label = "▾", ",".join(sorted(still_expanded)), f"Collapse {host}'s ports"
        else:
            arrow, exp_val, exp_label = "▸", ",".join(sorted(expanded | {host})), f"Expand {host}'s ports"
        toggle_qs = filters_to_query_string(
            {**persisted, "expand": exp_val, "page": str(page), "page_size": str(page_size)}
        )
        confidence_cell = cards.first_use_pill(row["mcp_confidence"], derive.CONFIDENCE_GLOSS, derive.CONFIDENCE_PILL, seen_confidence)
        # RV08: replaces the Access column - mcp_state is strictly more
        # expressive (access is a pure function of it, RV04's own
        # measurement), so filtering on both was filtering one column twice.
        mcp_state_cell = cards.first_use_gloss(row["mcp_state"], derive.STATE_GLOSS, seen_state)
        # RV08: the genuinely missing column - resolution_status never had
        # its own cell on this table at all, even though every other enum
        # column here gets the same human-gloss treatment.
        probe_result_cell = cards.first_use_gloss(row["resolution_status"], derive.RESOLUTION_STATUS_GLOSS, seen_resolution)
        # D42: a NULL last_seen_live always renders a REASON where a date
        # would go (last_seen_cell) - .null marks that cell as reason-
        # instead-of-date, the same treatment the pager's own empty-page
        # message already gets.
        last_seen_cls = ' class="null"' if row["last_seen_live"] is None else ""
        body_rows.append(
            f'<tr id="{row_id}"><td class="exp">'
            f'<a href="?{toggle_qs}#{row_id}" aria-label="{_e(exp_label)}">{arrow}</a></td>'
            f'<td class="mono">{_e(host)}</td><td class="n">{row["port_count"]:,}</td>'
            f'<td>{confidence_cell}</td><td>{mcp_state_cell}</td><td>{probe_result_cell}</td>'
            f'<td{last_seen_cls}>{_e(last_seen_cell(row["last_seen_live"], row["last_seen_live_reason"]))}</td>'
            f'<td>{_e(row["last_seen_source"]) or "—"}</td>'
            f'{takeover_cell_html(row["takeover_code"], row["takeover_port"], row["port"], row["verdict_review"])}'
            f'<td>{_e(_bare_date(row["checked_at"])) or "—"}</td>'
            f'<td>{_e(row["arm"])}</td></tr>'
        )
        if host in expanded:
            for port_row in expansion_rows[host]:
                state_cell = cards.first_use_gloss(port_row["mcp_state"], derive.STATE_GLOSS, seen_state)
                resolution_cell = cards.first_use_gloss(
                    port_row["resolution_status"], derive.RESOLUTION_STATUS_GLOSS, seen_resolution
                )
                detail = (
                    f'{resolution_cell} · protocol '
                    f'{_e(port_row["protocol_version"]) or "—"} · '
                    f'<code>{_e(port_row["endpoint_path"]) or "—"}</code> · '
                    f'takeover {_e(takeover_cell(port_row["takeover_code"]))}'
                )
                body_rows.append(
                    f'<tr class="sub"><td></td>'
                    f'<td class="mono">:{port_row["port"]} → {state_cell}</td>'
                    f'<td colspan="9">{detail}</td></tr>'
                )

    if not rows and total > 0:
        # A valid page number past the last one - the row set is legitimately
        # empty, but an empty <tbody> under a count claiming `total` rows
        # reads as a bug, not a boundary. Say so and link back to page 1.
        back_qs = _nav_query_string(persisted, page_size, 1)
        table_html = (
            '<div class="tblwrap"><p class="null">No rows on this page '
            f'(page {page} of {total:,} row{"s" if total != 1 else ""} under the active filter). '
            f'<a href="?{back_qs}">Back to page 1</a>.</p></div>'
        )
    elif not rows:
        # D54: total == 0 too - zero rows match the active filter combination
        # at all (not a page boundary). A bare <tbody></tbody> under this
        # heading read as a bug with no way to tell "nothing matches" from
        # "the page crashed silently" - name the filters that produced zero.
        table_html = (
            '<div class="tblwrap"><p class="null">No rows match the active filter '
            f"({_e(_active_filters_description(persisted))}).</p></div>"
        )
    else:
        table_html = (
            '<div class="tblwrap"><table><thead><tr>'
            "<th></th><th>Host</th><th class=\"n\">Ports</th><th>Confidence</th><th>MCP state</th>"
            "<th>Probe result</th><th>Last seen live</th><th>Source</th><th>Takeover</th><th>Checked</th><th>Arm</th>"
            "</tr></thead><tbody>"
            + "".join(body_rows)
            + "</tbody></table></div>"
        )

    empty_date_caveat = payload_["empty_date_caveat_html"]
    checked_at_caveat = payload_["checked_at_caveat_html"]
    if checked_at_caveat:
        checked_at_caveat = f'<div class="caveat">{checked_at_caveat}</div>'
    dark_reachability_caveat = payload_["dark_reachability_caveat_html"]
    if dark_reachability_caveat:
        dark_reachability_caveat = f'<div class="caveat">{dark_reachability_caveat}</div>'
    ip_summary_details = payload_["ip_summary_details_html"]
    ip_followups = payload_["ip_followups_html"]

    page_note_html = "".join(f'<p class="null">{_e(n)}</p>' for n in payload_["notes"])
    review_notes_html = (
        _REVIEW_DEFERRAL_NOTE + _REVIEW_RECONCILIATION_NOTE if axis_renders["review"] else ""
    )

    if rows:
        showing_start = (page - 1) * page_size + 1
        showing_end = showing_start + len(rows) - 1
    else:
        showing_start = showing_end = 0
    prev_page, next_page = page - 1, page + 1
    prev_link = (
        f'<a href="?{_nav_query_string(persisted, page_size, prev_page)}">&laquo; prev</a>'
        if page > 1 else '<span class="disabled">&laquo; prev</span>'
    )
    # D46: gating on `showing_end < total` alone left `next »` live past the
    # last page - an out-of-range page renders zero rows, so showing_end is
    # 0, and 0 < total is true for any non-empty table (page 99999 linked to
    # page 100000). Gate on the page itself being in range instead: there is
    # a next page iff this page didn't already reach `total`.
    next_link = (
        f'<a href="?{_nav_query_string(persisted, page_size, next_page)}">next &raquo;</a>'
        if page * page_size < total else '<span class="disabled">next &raquo;</span>'
    )
    pager_html = (
        '<div class="pager">' + prev_link
        + f'<span class="showing">showing {showing_start:,}-{showing_end:,} of {total:,}</span>'
        + next_link + "</div>"
    )

    # D68: `total` and `port_total` each apply the active filter independently
    # at its own grain, so neither is a subset of the other - a host absent
    # from the `total` host rows can still contribute a port row to
    # `port_total` (orphaned), and a host present in `total` can have ports
    # of its own that don't match the filter and so are missing from
    # `port_total` (hidden). Stated only when nonzero, so the unfiltered
    # render (both zero by construction) stays unchanged.
    # D99: "neither contains the other" is a claim about BOTH directions -
    # rendering it when only one of the two counts is nonzero contradicted
    # the sentence's own second number (e.g. "...and 0 ports ... excluded").
    # A one-sided gap gets a one-sided clause instead.
    orphans_n = orphans_hidden["orphans"]
    hidden_n = orphans_hidden["hidden"]
    grain_gap_note = ""
    if orphans_n and hidden_n:
        grain_gap_note = (
            " Neither figure contains the other: "
            f'{orphans_n:,} of the probe targets belong to a host '
            f'absent from the {total:,} host rows above, and '
            f'{hidden_n:,} ports of those listed hosts are excluded '
            "from the probe-target count."
        )
    elif orphans_n:
        grain_gap_note = (
            f' {orphans_n:,} of the probe targets belong to a host absent from '
            f'the {total:,} host rows above; every port of every listed host is '
            "counted in the probe-target total."
        )
    elif hidden_n:
        grain_gap_note = (
            f' {hidden_n:,} ports of those listed hosts are excluded from the '
            "probe-target count; no probe target belongs to a host absent from "
            f"the {total:,} host rows above."
        )
    # RV31: the active filter combination is now stated in words on every
    # render, not only inside the "no rows match" caveat - a reader with a
    # long query string (or several checked boxes on one axis) should never
    # have to reconstruct what is applied by re-scanning the controls.
    active_filters_html = (
        f'<div class="active-filters">Filtering on {_e(_active_filters_description(persisted))}.</div>'
        if persisted else '<div class="active-filters">No filter applied.</div>'
    )
    form_html = (
        f'<form class="filters" method="get">{filter_html}{active_filters_html}'
        f'<div class="count">{total:,} host row{"s" if total != 1 else ""} under the active '
        f'filter &middot; {port_total:,} probe target{"s" if port_total != 1 else ""} '
        f'(host row = host grain, probe target = port grain, counted directly against '
        f'the port grain - never derived from a host row\'s port_count)'
        f'{grain_gap_note}</div>'
        "</form>"
    )
    caveats_html = (
        f'<div class="caveat">{empty_date_caveat}{ip_summary_details}</div>'
        f"{checked_at_caveat}"
        f"{dark_reachability_caveat}"
        f"{ip_followups}"
    )
    # D75: scoped exactly the way runs.py already scopes its own identical
    # guard to `card_html` alone - `page_note_html`/`table_html` echo the
    # visitor's raw filter value into visible prose (a rejection note or the
    # "no rows match" message), which may legitimately contain a literal
    # '%' that is real user data, never developer prose. Checking them here
    # collided D54's "every rejected input says so, literally" with D55's
    # guard: EVERY rejection note was a live crash vector. `form_html`/
    # `caveats_html` are entirely developer-authored and stay the only place
    # a stray pooled percentage can hide.
    # RV31 regression, fixed here: `active_filters_html` also echoes the
    # visitor's raw filter values (in prose, not a `value="..."` attribute),
    # so it belongs beside `page_note_html`/`table_html` in that same
    # exclusion, not inside the developer-authored text this guard checks -
    # a `%`-bearing filter (D54's own AC5 example, `?host=%25`) was 500ing.
    cards.assert_no_bare_percentage(
        "targets",
        (form_html + caveats_html).replace(active_filters_html, ""),
        allowed_patterns=(re.compile(r'value="[^"]*"'),),
    )

    page = (
        '<section id="targets"><h2>Every probed target '
        '<span class="n">host grain · expand a row for its ports</span></h2>'
        f"{form_html}"
        f"{review_notes_html}"
        f"{page_note_html}"
        f"{pager_html}"
        f"{table_html}"
        f"{caveats_html}"
        "</section>"
    )
    return page
