"""D08: the funnel screen - seed -> mcp_confidence -> live/dark ->
takeoverable, over the deduplicated union (mockup.html #funnel).

Absolute counts only. DASHBOARD.md's founding rule for this screen: these
runs are near-disjoint populations selected by different rules, not repeated
measurements of one population, so a pooled percentage (e.g. "MCP_OPEN is
32% of the host arm and 43% of the registry arm") is a weighted average of
the selection rules that moves when the next arm freezes. Nothing rendered
here is a POOLED rate; every cross-arm number is a count. That caveat's own
worked example - a NAMED per-arm rate, computed from whatever arms are
actually loaded, never the literal 32/43 - is the one percentage this stage
card is allowed to carry on its own account (D35: an earlier version banned
every '%' outright, which enforced the rule but also deleted the evidence
for it). `_assert_no_pooled_percentage` is the enforcement: it strips every
occurrence matching a named per-arm or single-run pattern and raises if a
'%' survives - the takeoverable rung's own already-verified coverage
percentage (D14) is the other pattern it recognises, since that too is a
single coverage statistic, never a pooled rate.

mcp_confidence and access (see derive.py) are two pure functions of the SAME
mcp_state column, and the crosstab between them is 1:1 with no exceptions -
each MCP-positive state maps to exactly one (confidence, access) pair.
RV04: the Access pane this fact made redundant is gone; the MCP confidence
pane instead expands into the raw mcp_state values behind each tier, which
carries strictly more information (access's UNREACHED band used to merge
MCP_PRESENT_UNREACHED and MCP_ENDPOINT_PROBE_FAILED into one; they now render
apart, in their own confidence tiers, where they always belonged).
`derive.access`/`ACCESS_LABELS`/the access column/`access_bands` all stay -
other consumers exist (targets.py's own access column/filter, until RV08).

Every stage that claims to partition a total is checked against a caller-
supplied `expected_*` value and raises `FunnelPartitionError`, naming the
stage, if the bands don't sum to it - mirroring cards.PartitionSpec's
raise-instead-of-render-wrong convention (D10). The composition strip is
checked the same way, against the SAME `probe_targets` total the header
above it counts: it reads `inventory_derived` (D18's own materialised,
deduplicated table - never `state` directly; D18's own guard forbids that),
grouped by (snapshot, arm), which attributes every one of the header's own
rows to exactly one run, so its total is always exactly the header's
`probe_targets`, never a claim that legitimately drifts. That is NOT the
same figure the `runs` screen prints for a given run, though: `runs` counts
that run's own raw `state` rows, so a target shared by more than one loaded
run is attributed here to whichever run's observation the dedup kept, and
counted there under every run that saw it - D38's on-page note names this
explicitly rather than letting a reader assume the two screens always
agree.

The takeoverable rung is read from D14 (watch_reader) and computes no
verdict of its own; a watch directory with no runs yet renders that absence
honestly rather than as a measured zero.

stdlib only: html + os (os.path.isdir, to tell "directory absent" from
"configured but empty" without a network call). No file I/O beyond the
connection given, no network.
"""
import html as html_lib
import os
import re

from . import cards, derivations, derive, inventory, load, payload, targets, watch_reader

_CONFIDENCE_ORDER = ("CONFIRMED", "PROBABLE", "INDICATED", "NONE")

# Host grain, exactly one row per host (name-keyed) or per IP (kind='ip') -
# the UNION D09's targets.py already established for the same reason: only
# a host-grain rollup guarantees each host contributes to exactly one
# mcp_confidence/access band. Counting count(DISTINCT host) at the PORT
# grain instead double-counts any multi-port host whose ports land in
# different bands (a real shape in this data - see inventory.py's
# port_count).
HOST_GRAIN_UNION_SQL = (
    "SELECT host, mcp_confidence, access FROM inventory_host_derived "
    "UNION ALL SELECT host, mcp_confidence, access FROM inventory_ip_host_derived"
)


class FunnelPartitionError(Exception):
    """A funnel stage's bands don't sum to its declared denominator."""


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _n(value):
    """Thousands-separated for a plain int/float count; escaped as-is
    otherwise - D36: every count on this screen must carry a separator, not
    just the ones already routed through cards.render_card's table cells."""
    return f"{value:,}" if isinstance(value, (int, float)) and not isinstance(value, bool) else _e(value)


def _assert_sum(stage_name, actual, expected):
    if actual != expected:
        raise FunnelPartitionError(
            f"funnel stage {stage_name!r} bands sum to {actual}, expected {expected}"
        )


HEADER_SQL = (
    "SELECT (SELECT count(*) FROM inventory_host_derived), "
    "(SELECT count(*) FROM inventory_ip_host_derived), "
    "(SELECT count(*) FROM inventory)"
)


def header_counts(conn):
    """{names, ip_hosts, host_rows, probe_targets} over the whole
    deduplicated union. `names` (real hostnames) and `ip_hosts` (IP
    literals, no hostname to normalise to) are the two figures the header
    must print SEPARATELY and labelled - a prior version summed them and
    called the sum "hostnames", which was false for the IP-keyed share
    (D24). `host_rows` is that sum, kept only as the internal denominator
    the confidence/access bands below partition (those bands are a
    host-GRAIN rollup and legitimately include both); it is never itself
    rendered as "hostnames". `probe_targets` is the port-grain row count."""
    names, ip_hosts, probe_targets = conn.execute(HEADER_SQL).fetchone()
    return {
        "names": names,
        "ip_hosts": ip_hosts,
        "host_rows": names + ip_hosts,
        "probe_targets": probe_targets,
    }


COMPOSITION_SQL = (
    # D38: was `seed`, the raw per-run seed count - it sums to MORE than the
    # deduplicated union (67,817 vs the header's 65,659 on the real census)
    # with no reconciliation on the page, and (separately) undercounts any
    # run against what `runs` prints for it whenever `state` adds a row
    # `seed` never had (a redirect's final host, D23). `inventory_derived`
    # is the materialised, deduplicated table D18 already requires every
    # funnel query to read instead of a raw base table (never `state`
    # directly - test_rendering_the_funnel_twice_issues_no_base_table_scans
    # enforces it) - grouping it by (snapshot, arm) attributes every one of
    # the header's own rows to exactly one run, so this now sums to EXACTLY
    # the header's own probe_targets, always, not just on a fixture that
    # happens to have no cross-run overlap.
    "SELECT snapshot, arm, count(*) FROM inventory_derived GROUP BY snapshot, arm ORDER BY snapshot"
)


def composition(conn):
    """Per-run counts of the deduplicated union, at the SAME grain as the
    seed/confidence stages' own `probe_targets` denominator - a partition of
    it, asserted to sum to it (render_body passes header_counts'
    probe_targets in as `expected_total`). NOT the same figure /runs prints
    for a run: /runs counts that run's own raw `state` rows, so a target
    shared by more than one loaded run is attributed here to whichever run's
    observation the dedup kept, and to every run that saw it over there -
    `render_body` states this in words next to the strip rather than leaving
    a reader to assume the two screens always agree."""
    rows = conn.execute(COMPOSITION_SQL).fetchall()
    return [{"snapshot": r[0], "arm": r[1], "targets": r[2]} for r in rows]


# D72: the access/live-dark rungs' own per-run composition, at the SAME
# probe-target grain as COMPOSITION_SQL but scoped to that rung's own
# population - `mcp_confidence != 'NONE'` is exactly ACCESS_TARGETS_SQL's
# own WHERE clause below, and `resolution_status IN (...)` is
# dark_narrow_reason_split's (derivations.py), so each is guaranteed to sum
# to that rung's own already-displayed total rather than a second,
# independently-derived figure that could drift from it.
ACCESS_COMPOSITION_SQL = (
    "SELECT snapshot, arm, count(*) FROM inventory_derived "
    "WHERE access IS NOT NULL GROUP BY snapshot, arm ORDER BY snapshot"
)
DARK_NARROW_COMPOSITION_SQL = (
    "SELECT snapshot, arm, count(*) FROM inventory_derived "
    "WHERE resolution_status IN ('NO_DNS','DANGLING_CNAME') "
    "GROUP BY snapshot, arm ORDER BY snapshot"
)


def access_composition(conn):
    """Per-run counts of the MCP-positive subset only - same shape as
    `composition()`, scoped like `access_bands`."""
    rows = conn.execute(ACCESS_COMPOSITION_SQL).fetchall()
    return [{"snapshot": r[0], "arm": r[1], "targets": r[2]} for r in rows]


def dark_narrow_composition(conn):
    """Per-run counts of the narrow-dark subset only - same shape as
    `composition()`, scoped like `dark_definitions`'s 'narrow' row."""
    rows = conn.execute(DARK_NARROW_COMPOSITION_SQL).fetchall()
    return [{"snapshot": r[0], "arm": r[1], "targets": r[2]} for r in rows]


# D72: the takeoverable rung's own per-run composition has no WHERE clause
# of its own - its population is a HOST list (the watcher's dark rows, or
# this snapshot's own judged-verdict hosts), not a column predicate on
# inventory_derived - so the real statement passed to `conn.execute` binds
# that host list as parameters (`_host_scoped_composition` below) rather
# than naming a single SQL constant.
# D112: the query panel used to show that shape with the host list replaced
# by an angle-bracketed prose token, which is neither valid SQL nor a value
# a reader can run. Fixed by nesting `derivations.JUDGED_TAKEOVERABLE_HOSTS_SQL`
# - the same population the fallback branch (`_fallback_coverage_stage_html`)
# actually binds - as a subquery: runnable as-is, and it inlines no hostname.
HOST_SCOPED_COMPOSITION_SQL_SHAPE = (
    "SELECT snapshot, arm, count(*) FROM inventory_derived "
    f"WHERE host IN ({derivations.JUDGED_TAKEOVERABLE_HOSTS_SQL}) "
    "GROUP BY snapshot, arm ORDER BY snapshot"
)


def _host_scoped_composition(conn, hosts):
    """Per-run counts of inventory_derived restricted to `hosts` - same
    shape as `composition()`, at the probe-target (port) grain, so a
    multi-port host contributes one row per port exactly like the strip
    does. Never asserted against a NAME-grain figure computed elsewhere
    (the takeoverable rung's own headline count) - that would compare two
    different grains as though they were a partition of one another."""
    if not hosts:
        return []
    placeholders = ",".join("?" * len(hosts))
    sql = (
        f"SELECT snapshot, arm, count(*) FROM inventory_derived "
        f"WHERE host IN ({placeholders}) GROUP BY snapshot, arm ORDER BY snapshot"
    )
    rows = conn.execute(sql, list(hosts)).fetchall()
    return [{"snapshot": r[0], "arm": r[1], "targets": r[2]} for r in rows]


CONFIDENCE_HOST_ROWS_SQL = (
    f"SELECT mcp_confidence, count(*) FROM ({HOST_GRAIN_UNION_SQL}) GROUP BY mcp_confidence"
)
CONFIDENCE_TARGETS_SQL = (
    "SELECT mcp_confidence, count(*) FROM inventory_derived GROUP BY mcp_confidence"
)
# D67: a THIRD reading of the same rows - "hosts with AT LEAST ONE port in
# this band", counted at the port grain directly (inventory_derived, never
# the host_rows rollup). This is NOT the same class as `host_rows` ("host
# rows whose STRONGEST port is in this band"): a multi-port host whose ports
# land in two different bands rolls up into exactly one host_rows band but
# is one of this band's any_port_hosts for EVERY band one of its ports
# lands in. Never asserted to sum to anything - that would assert a
# partition this figure does not claim to be.
CONFIDENCE_ANY_PORT_HOSTS_SQL = (
    "SELECT mcp_confidence, count(DISTINCT host) FROM inventory_derived GROUP BY mcp_confidence"
)


def confidence_bands(conn, expected_host_rows, expected_targets):
    """{band: {host_rows, probe_targets, any_port_hosts}} for every
    mcp_confidence value. `host_rows` and `probe_targets` are checked to
    partition exactly the caller-supplied totals - the caller (render_body)
    passes header_counts' own numbers, so this always partitions the same
    denominator the header just printed. `host_rows` is counted at the host
    grain (HOST_GRAIN_UNION_SQL, names + IP literals together) so a
    multi-port host whose ports land in different bands is never
    double-counted - it is deliberately NOT called "hostnames": a band's
    host_rows figure includes whatever IP-keyed share that band carries
    (D24). `any_port_hosts` (D67) is a THIRD, unpartitioned reading - see
    CONFIDENCE_ANY_PORT_HOSTS_SQL - kept alongside `host_rows` and
    `probe_targets` because `host_rows` and `probe_targets` are two
    DIFFERENT CLASSES at two different grains, not one population: a band
    can (and on the real census routinely does) show more probe_targets
    than host_rows, and `any_port_hosts` is what explains why.

    D74: the host_rows `_assert_sum` below is NOT an independent check.
    `CONFIDENCE_HOST_ROWS_SQL` GROUPs `HOST_GRAIN_UNION_SQL` by band, and
    `expected_host_rows` (header_counts' `names + ip_hosts`) is `count(*)`
    over that exact same UNION ALL - a GROUP BY count(*) over a source
    always sums to that source's own total row count, so no DB state can
    ever make this side raise; it stays only as a regression guard against a
    future edit that scopes one query but not the other. The probe_targets
    `_assert_sum` right after it IS independent: `CONFIDENCE_TARGETS_SQL`
    reads `inventory_derived` while `expected_targets` is `count(*) FROM
    inventory`, two different tables that can genuinely diverge. The
    RV05 retired the paragraph that used to state this distinction on the
    page (the confidence pane now carries one grounded sentence per tier
    instead) - this comment is where the distinction lives now."""
    host_rows = dict(conn.execute(CONFIDENCE_HOST_ROWS_SQL).fetchall())
    target_rows = dict(conn.execute(CONFIDENCE_TARGETS_SQL).fetchall())
    any_port_hosts = dict(conn.execute(CONFIDENCE_ANY_PORT_HOSTS_SQL).fetchall())
    bands = {
        band: {
            "host_rows": host_rows.get(band, 0),
            "probe_targets": target_rows.get(band, 0),
            "any_port_hosts": any_port_hosts.get(band, 0),
        }
        for band in set(host_rows) | set(target_rows) | set(any_port_hosts)
    }
    # D74: true by construction - see the docstring above. Kept as a
    # regression guard, not a live-data check.
    _assert_sum(
        "mcp_confidence (host_rows)",
        sum(b["host_rows"] for b in bands.values()),
        expected_host_rows,
    )
    # D74: the real cross-table check - inventory_derived against inventory.
    _assert_sum(
        "mcp_confidence (probe_targets)",
        sum(b["probe_targets"] for b in bands.values()),
        expected_targets,
    )
    return bands


# RV04: the expansion that replaces the dropped Access pane - the raw
# mcp_state values folding into each mcp_confidence tier, at the SAME
# probe_targets (port) grain CONFIDENCE_TARGETS_SQL already partitions (never
# the host-grain rollup, which discards a multi-port host's OWN per-port
# state - see HOST_GRAIN_UNION_SQL's docstring on why that grain is unsafe
# for anything but "this host's single strongest band").
CONFIDENCE_STATE_BREAKDOWN_SQL = (
    "SELECT mcp_confidence, mcp_state, count(*) FROM inventory_derived "
    "GROUP BY mcp_confidence, mcp_state"
)


def confidence_state_breakdown(conn, conf_bands):
    """{tier: {mcp_state: probe_targets}} - checked to sum to `conf_bands`'
    own probe_targets figure for that tier, so a future mapping change (a
    state added to derive.py's tier sets without a matching row here) is
    caught the same way confidence_bands' own partition is."""
    rows = conn.execute(CONFIDENCE_STATE_BREAKDOWN_SQL).fetchall()
    breakdown = {}
    for tier, state, count in rows:
        breakdown.setdefault(tier, {})[state] = count
    for tier, states in breakdown.items():
        _assert_sum(
            f"mcp_confidence state breakdown ({tier})",
            sum(states.values()),
            conf_bands[tier]["probe_targets"],
        )
    return breakdown


ACCESS_HOST_ROWS_SQL = (
    f"SELECT access, count(*) FROM ({HOST_GRAIN_UNION_SQL}) "
    "WHERE access IS NOT NULL GROUP BY access"
)
ACCESS_TARGETS_SQL = (
    "SELECT access, count(*) FROM inventory_derived WHERE access IS NOT NULL GROUP BY access"
)
# D67: see CONFIDENCE_ANY_PORT_HOSTS_SQL - same third reading, over access.
ACCESS_ANY_PORT_HOSTS_SQL = (
    "SELECT access, count(DISTINCT host) FROM inventory_derived "
    "WHERE access IS NOT NULL GROUP BY access"
)

MCP_POSITIVE_HOST_ROWS_SQL = (
    f"SELECT count(*) FROM ({HOST_GRAIN_UNION_SQL}) WHERE mcp_confidence != 'NONE'"
)
MCP_POSITIVE_TARGETS_SQL = (
    "SELECT count(*) FROM inventory_derived WHERE mcp_confidence != 'NONE'"
)


def access_bands(conn, expected_host_rows, expected_targets):
    """{band: {host_rows, probe_targets, any_port_hosts}} for every access
    value - a separate axis over the MCP-positive subset only. `host_rows`
    and `probe_targets` are checked to partition the caller-supplied
    MCP-positive host_rows/target counts (access is NULL, by construction,
    for confidence=NONE rows). `host_rows` includes both names and IP
    literals, same caveat as confidence_bands. `any_port_hosts` (D67) is the
    same unpartitioned third reading - see confidence_bands' own docstring.

    RV04: no renderer calls this any more - the funnel page dropped its
    Access rung in favour of the mcp_confidence pane's own per-mcp_state
    breakdown. Kept (with its own SQL constants and `access_composition`
    below) because `derive.access`/`ACCESS_LABELS`/the access column all
    stay for other consumers (targets.py's own access column/filter, until
    RV08) - exercised directly by this module's own tests now, rather than
    indirectly through render_body."""
    host_rows = dict(conn.execute(ACCESS_HOST_ROWS_SQL).fetchall())
    target_rows = dict(conn.execute(ACCESS_TARGETS_SQL).fetchall())
    any_port_hosts = dict(conn.execute(ACCESS_ANY_PORT_HOSTS_SQL).fetchall())
    bands = {
        band: {
            "host_rows": host_rows.get(band, 0),
            "probe_targets": target_rows.get(band, 0),
            "any_port_hosts": any_port_hosts.get(band, 0),
        }
        for band in set(host_rows) | set(target_rows) | set(any_port_hosts)
    }
    _assert_sum(
        "access (host_rows)",
        sum(b["host_rows"] for b in bands.values()),
        expected_host_rows,
    )
    _assert_sum(
        "access (probe_targets)",
        sum(b["probe_targets"] for b in bands.values()),
        expected_targets,
    )
    return bands


def dark_stage(conn):
    """{'narrow': {hostnames, probe_targets}, 'wide': {...}} - not asserted
    to sum to anything else; narrow and wide are two readings of the same
    rows, not a partition of the union."""
    card = derivations.dark_definitions(conn)
    return {row[0]: {"hostnames": row[1], "probe_targets": row[2]} for row in card.rows}


def field_disagreement_stage(conn):
    """D22: {'resolution_status': {...}, 'host_dark_reason': {...},
    'disagreement': {...}, 'impossible_handshake_marked_dark': {...}} - see
    derivations.dark_field_disagreement for what each key counts. Not
    asserted to sum to anything; these are four different readings of the
    same rows, not a partition."""
    card = derivations.dark_field_disagreement(conn)
    return {row[0]: {"hostnames": row[1], "probe_targets": row[2]} for row in card.rows}


MCP_OPEN_RATE_BY_ARM_SQL = (
    "SELECT arm, sum(CASE WHEN mcp_state = 'MCP_OPEN' THEN 1 ELSE 0 END), count(*) "
    "FROM inventory_derived GROUP BY arm"
)


def mcp_open_rate_by_arm(conn):
    """[(arm, open_count, total, pct)] over each LOADED arm's targets in the
    materialised, deduplicated union (`inventory_derived` - never the raw
    `state` table: D18's own guard forbids `render_body` from scanning a
    base table directly) - a NAMED per-arm rate, never pooled across arms.
    This is the top caveat's own worked example (D35): DASHBOARD.md measured
    32% for the host arm against 43% for the registry arm on the real
    census, but that is a fact about which arms happen to be loaded, not a
    literal to print - on a different snapshot set this reads differently,
    which is exactly what the caveat is warning about."""
    rows = conn.execute(MCP_OPEN_RATE_BY_ARM_SQL).fetchall()
    return [
        (arm, open_count, total, round(100 * open_count / total, 1) if total else 0.0)
        for arm, open_count, total in rows
    ]


ARM_RUN_COUNTS_SQL = "SELECT arm, count(DISTINCT snapshot) FROM inventory_derived GROUP BY arm"


def _arm_run_counts(conn):
    """{arm: count(distinct snapshot)} - lets the caveat's own worked
    example say when the arm it names is actually a pool of more than one
    run, rather than silently treating "per arm" as always "per single
    population" (D46: `censys_web` pools its 08-16 web run and 08-17 delta
    run - the ONE pair DASHBOARD.md itself singles out as selected to
    exclude each other's names by construction, and on the real census it is
    exactly the arm this caveat's own "lowest" side names). Read from
    `inventory_derived` (materialised, D18) - never `state`, which
    `test_rendering_the_funnel_twice_issues_no_base_table_scans_either_time`
    forbids this module from scanning directly."""
    return dict(conn.execute(ARM_RUN_COUNTS_SQL).fetchall())


def _pool_note(arm, run_counts):
    n = run_counts.get(arm, 1)
    if n <= 1:
        return ""
    return (
        f" ({_n(n)} runs pooled under this one arm label — admissible here: "
        "MCP_OPEN is a property of the arm's own deduplicated union of "
        "targets, not an average across separate populations)"
    )


def _mcp_open_rate_example_html(conn):
    rates = [r for r in mcp_open_rate_by_arm(conn) if r[2] > 0]
    if not rates:
        return ""
    run_counts = _arm_run_counts(conn)
    if len(rates) == 1:
        arm, _open, _total, pct = rates[0]
        return f' <b>MCP_OPEN is {pct}% of the {_e(arm)} arm{_pool_note(arm, run_counts)}.</b>'
    highest = max(rates, key=lambda r: r[3])
    lowest = min(rates, key=lambda r: r[3])
    return (
        f' <b>MCP_OPEN is {highest[3]}% of the {_e(highest[0])} arm'
        f'{_pool_note(highest[0], run_counts)} against '
        f'{lowest[3]}% of the {_e(lowest[0])} arm{_pool_note(lowest[0], run_counts)}.</b>'
    )


class FunnelPooledPercentageError(Exception):
    """A '%' rendered in the funnel stage card that isn't one of the named
    per-arm or single-run rates DASHBOARD.md permits - every other
    percentage on this screen would be a pooled cross-arm rate."""


# D35: named, single-arm or single-run rates only - the two D14 coverage
# patterns (already-verified, never pooled) and the caveat's own per-arm
# MCP_OPEN example above. Anything else matching '%' is a pooled rate this
# screen must never render.
# D43: `[^<]+? arm` matched ANY text ending in the word "arm", pooled or
# not - "MCP_OPEN is 32.0% of the pooled census across every arm" passed it
# clean. An arm name is always a single token, but not always a single WORD
# - load._derive_arm joins multi-family arms with "+" (e.g. "censys+shodan")
# - so the anchor is "one token, no spaces" (`[\w+]+`), not "one \w+ word".
# A pooled phrase always has spaces between "the" and "arm", so it still
# can't match.
# D55: that anchor alone still let a single FAKE token through - "the pooled
# arm", "the whole arm", "the census arm" are each one token with no spaces,
# so they matched clean too. The pattern below now captures the token and
# `_assert_no_pooled_percentage` only strips a match whose captured token is
# an arm this DB actually has loaded - a made-up single-word stand-in for
# "everything" is never stripped, so it survives to trip the bare-'%' check.
#
# D111: the drill card's cross-arm follow-up moved from "N% of the ARM arm's
# RATE" (grammatically "a percentage OF a rate", and it repeated the rate
# noun) to the mockup's own register - possessor, then its rate in
# parentheses, e.g. "the censys_web arm's no-evidence rate (31.6%) ... the
# censys+shodan arm's (11.7%)" - which the first alternative above never
# matches (no leading "N% of the"). The second alternative recognises that
# shape too, keyed on the SAME "the ARM arm's" possessor `_assert_no_pooled_
# percentage` already validates against `loaded_arms` for the first shape,
# so a fake arm name in this shape still isn't given a free pass - only a
# real, loaded arm's rate is ever stripped. `[^()%]*` covers both the
# noun-bearing mention (first arm) and the elided one (second arm, "arm's
# (N%)" with no rate word before the paren). The apostrophe alternates
# between a literal `'` (direct calls, and any raw string a test builds by
# hand) and `&#x27;` (the real render path: `followup_links_html` runs the
# question text through `html.escape`, which turns `'` into that entity
# before this guard ever sees it).
_PER_ARM_PCT_RE = re.compile(
    r"[\d.]+% of the ([\w+]+) arm\b"
    r"|the ([\w+]+) arm(?:'|&#x27;)s [^()%]*\([\d.]+%\)"
)
_ALLOWED_PCT_PATTERNS = (
    re.compile(r"RDAP has run on [\d,]+ of [\d,]+ names — [\d.]+%"),
    re.compile(r"For [\d.]+% of this inventory"),
    # The composition strip's own inline CSS bar widths (D36) - a rendering
    # detail of the visualisation, never a rate over this census's data.
    # D55: was a bare `width:[\d.]+%`, which strips ANY occurrence of that
    # text anywhere in the page - including prose a pooled-rate sentence
    # could be dressed up with (`"...width:38.0% of the pooled arm..."`).
    # Anchored to the one shape the composition strip actually emits
    # (funnel.py's own `<i style="width:N%;` bar) so the exemption can only
    # ever match real CSS, never page text.
    re.compile(r'<i style="width:[\d.]+%;'),
)


# D43: widening the guard to the whole page (findings section included)
# surfaced two real false positives that are '%' but never a rate:
# `paas_zone_by_watchlist`'s own SQL used `LIKE '%.' || zone` (D44 replaced
# that join with a GROUP BY over the stored `paas_zone` column, so this
# particular source no longer applies, but the stripping below stays - SQL
# text in a <details> is never a rate regardless of what it contains), HTML-
# escaped into every card's collapsed <details>; and every followup link's
# `urlencode`d href carries percent-encoding for its `q`/`sql` params
# (`%3F`, `%28`, ...) - and because hex digits are half the alphabet of a
# percent-escape, one escape's trailing digit routinely sits right next to
# the next escape's '%' (".../%28%27azure...": the '8' from %28 touches the
# next '%'), so anchoring on "digit touches %" still false-positives on
# these. Both sources are structural, not prose a reader sees as a rate:
# SQL text always sits in a <details>, and a URL always sits in an href
# attribute value - neither is ever displayed as a percentage figure, so
# both are stripped before the scan and the check goes back to bare '%'.
_DETAILS_RE = re.compile(r"<details>.*?</details>", re.DOTALL)
_HREF_RE = re.compile(r'href="[^"]*"')


def _assert_no_pooled_percentage(stage_html, loaded_arms=None, extra_allowed_patterns=()):
    """`loaded_arms` is the set of arm names this DB actually has loaded
    (funnel.render_body passes `set(_arm_run_counts(conn))`) - a per-arm
    rate naming any other token is left in place so it trips the bare-'%'
    check below, rather than being stripped as if it were real. Callers with
    no arm set to check against (direct unit-test calls exercising the
    other patterns) get the pre-D55 behaviour: any single token passes.

    `extra_allowed_patterns` (D71) lets a caller outside this module - /drill
    and /runs, whose pages carry percentage shapes this module never renders
    (a single-run '% of everything it probed', an overlap ratio with no arm
    in it at all) - vet those shapes too, without reopening this function's
    own arm-name validation to every caller the way `cards.assert_no_bare_
    percentage`'s permissive `allowed_patterns` already does."""
    remaining = _DETAILS_RE.sub("", stage_html)
    remaining = _HREF_RE.sub("", remaining)
    if loaded_arms is None:
        remaining = _PER_ARM_PCT_RE.sub("", remaining)
    else:
        remaining = _PER_ARM_PCT_RE.sub(
            lambda m: "" if (m.group(1) or m.group(2)) in loaded_arms else m.group(0),
            remaining,
        )
    for pattern in _ALLOWED_PCT_PATTERNS + tuple(extra_allowed_patterns):
        remaining = pattern.sub("", remaining)
    if "%" in remaining:
        raise FunnelPooledPercentageError(
            "a '%' rendered in the funnel stage card outside the named per-arm/"
            f"per-run rates this screen allows: ...{remaining[max(remaining.index('%') - 40, 0):remaining.index('%') + 10]}..."
        )


# --- rendering ---------------------------------------------------------------

# RV06 classified every caveat as MISLEADING-NUMBER (stays adjacent to the
# number it qualifies, collapsed into a <details>) or METHODOLOGY (merged
# into a single top-of-page "how to read this page" card). RV29 deleted that
# card outright - a funnel that needs a preamble to be read has failed - so
# every METHODOLOGY constant below is now SHORT prose rendered inline, right
# next to the number it explains, never a separate page-wide block. The
# "host rows" grain used to get its own generic paragraph here too; it is
# gone with no replacement because `_band_html` already states it, per band,
# every time a band renders - a second generic statement of the same rule
# would be the exact redundancy this story exists to cut.

# METHODOLOGY, shortened: the worked per-arm rate example (D35) is still
# required (DASHBOARD.md's founding "counts, never rates" rule), just
# rendered next to the MCP-confidence numbers it is about instead of in a
# lead-in paragraph above every stage.
_RATES_METHODOLOGY = (
    "<b>Read as counts, never as rates.</b>{example}"
)

# METHODOLOGY, shortened: RV12's payload.Figure caveat for the `probe_targets`
# header figure - this exact string (not a paraphrase) must appear in the
# rendered HTML too, per the RV14 JSON/HTML contract
# (test_funnel_json_figures_match_the_rendered_html_for_the_same_fixture).
_PROBE_TARGETS_METHODOLOGY = (
    "<b>Probe targets</b> (port grain): not a count of distinct servers — "
    "some arms are IP-keyed, others hostname-keyed. Counted over "
    "<code>inventory</code> — every (host,port) with a matching seed row. "
    "<code>/runs</code> counts every (host,port) any loaded run actually "
    "probed, {state_distinct} in total — {gap} more than here (seed-less "
    "rows excluded by construction)."
)

# METHODOLOGY, shortened: same RV14 contract as above, for the `names`/
# `ip_hosts` header figures.
_NAME_VS_IP_METHODOLOGY = (
    "<b>Names vs IP-keyed hosts</b>: names is the true hostname count. "
    "IP-keyed hosts count separately — {reason}."
)

# METHODOLOGY, shortened: what the composition strip's bars mean, said once
# beside the strip itself rather than in a page-wide card.
_COMPOSITION_METHODOLOGY = (
    "<b>Per-run composition</b>: which run's observation the dedup kept, "
    "for each of the {total} deduplicated probe targets."
)


def _collapsed_caveat_html(summary, body_html, variant=""):
    """A MISLEADING-NUMBER caveat, collapsed next to the number it qualifies
    (req 2) - `summary` must name that figure, never the bare word 'note' or
    'caveat' (req 2's own wording)."""
    return f'<details class="caveat{variant}"><summary>{summary}</summary>{body_html}</details>'

# RV05: one sentence per mcp_confidence tier, grounded in s3_classify.py's own
# branches (dashboard-review.md, 2026-08-24) - replacing the long-form
# _CONFIDENCE_GLOSS prose this constant used to hold. The grey-area tiers
# (PROBABLE/INDICATED) get the words a reader is most likely to over-read the
# number without; CONFIRMED/NONE are the least ambiguous and stay short. Every
# count either sentence cites comes from `_tier_sentence_html`'s own
# confidence_state_breakdown lookup below, never a literal - the
# _CONFIDENCE_TIER_GLOSS name is scanned by
# test_no_hardcoded_counts_in_caveat_or_gloss_strings the same as every other
# GLOSS-suffixed constant in this module.
# RV06 EXEMPT (req 5): each sentence names what evidence puts a row in THAT
# tier - the pane's own scope, not a warning about a number that could be
# misread - so it stays visible rather than collapsing into a <details>.
_CONFIDENCE_TIER_GLOSS = {
    "CONFIRMED": (
        "We spoke MCP to it: a completed handshake or <code>server/discover</code> "
        "reply, an HTTP auth-challenge status carrying an MCP-specific marker "
        "(RFC 9728), or a body saying MCP is switched off."
    ),
    "PROBABLE": (
        "MCP-specific evidence in a response we actually got, but never a "
        "completed handshake: a 2xx carrying an <code>mcp-session-id</code> "
        "header and nothing further ({open_unconfirmed} probe targets), or MCP "
        "proof tokens present while the endpoint probe itself failed "
        "({endpoint_probe_failed} probe targets)."
    ),
    "INDICATED": (
        "We never obtained MCP evidence ourselves — the seed said MCP (a "
        "leaked <code>mcp-session-id</code> in a TLS banner, or a registry "
        "listing) and our probe never reached the endpoint. The weakest tier."
    ),
    "NONE": (
        "Probed, no MCP evidence — including {unreachable} unreachable and "
        "{indeterminate} indeterminate (TLS/WAF/redirect) probe targets, where "
        "the honest reading is “we couldn't tell,” not “it isn't "
        "MCP.”"
    ),
}


def _tier_sentence_html(tier, states):
    """RV05: renders `_CONFIDENCE_TIER_GLOSS[tier]`, filling in the tiers that
    cite a sub-count from `states` - this tier's own slice of
    `confidence_state_breakdown` (mcp_state -> probe_targets), never a
    literal, so the sentence's numbers track whichever snapshot set is
    loaded. `states` may be missing a key entirely (a fixture with no rows in
    that mcp_state) - `.get(..., 0)` renders zero rather than raising."""
    sentence = _CONFIDENCE_TIER_GLOSS[tier]
    if tier == "PROBABLE":
        sentence = sentence.format(
            open_unconfirmed=_n(states.get("MCP_OPEN_UNCONFIRMED", 0)),
            endpoint_probe_failed=_n(states.get("MCP_ENDPOINT_PROBE_FAILED", 0)),
        )
    elif tier == "NONE":
        indeterminate = sum(
            states.get(s, 0)
            for s in ("INDETERMINATE_REDIRECT", "INDETERMINATE_WAF", "INDETERMINATE_TLS")
        )
        sentence = sentence.format(
            unreachable=_n(states.get("UNREACHABLE", 0)),
            indeterminate=_n(indeterminate),
        )
    return f'<p class="gloss">{sentence}</p>'

# RV06 MISLEADING-NUMBER: qualifies the dark rung's own headline count (one
# word, "dark", carries two meanings) - collapsed into a <details> beside it
# by `_collapsed_caveat_html` in render_body.
_DARK_WIDE_GLOSS = (
    'Dark = the name itself is gone (<code>NO_DNS</code> {no_dns_hostnames}, '
    '<code>DANGLING_CNAME</code> {dangling_hostnames}) — someone could acquire '
    'it. The <b>wider</b> definition additionally counts <code>DEAD_A_RECORD</code> '
    'and reads <b>{wide_hostnames} hostnames / {wide_targets} probe targets</b>, '
    'but those are services merely down on domains still registered. Both are '
    'shown because one word carrying two meanings is how a {multiplier}&times; '
    'gap between them travels unnoticed.'
)

# RV06 MISLEADING-NUMBER: qualifies the same dark-rung headline (which field's
# count to trust) - collapsed into its own <details> beside it.
_DARK_FIELD_DISAGREEMENT_CAVEAT = (
    '<b>Two fields disagree on which names are dark, and this rung reports '
    'that rather than pick a winner.</b> <code>resolution_status</code> '
    'marks <b>{status_hostnames} hostnames</b> dark — kept as this rung\'s '
    'headline because it is the conservative reading, not because it has '
    'been verified correct. A second field, <code>dark_hosts</code> (the '
    'per-alias <code>host_dark_reason</code> s3_classify.py writes), marks '
    '<b>{field_hostnames}</b>. The two disagree on <b>{disagree_hostnames} '
    'hostnames</b>, and of those, <b>{impossible_hostnames} are '
    'impossible</b> under either reading: the record\'s own '
    '<code>liveness</code>/<code>mcp_state</code> say it completed an '
    'HTTP_OK MCP handshake (<code>MCP_OPEN</code> or '
    '<code>MCP_AUTH_PROTECTED</code>) while <code>dark_hosts</code> claims '
    'the name has no DNS record at all - a name cannot both resolve for a '
    'TLS handshake and have none. This layer reports the contradiction; it '
    'does not adjudicate which upstream field is right.{impossible_targets_note}'
)

# RV06 MISLEADING-NUMBER: a sub-clause of _DARK_FIELD_DISAGREEMENT_CAVEAT
# above (spliced into its {impossible_targets_note} placeholder) - collapses
# together with its parent, not separately.
_IMPOSSIBLE_TARGETS_NOTE = (
    ' At the probe-target grain the same predicate is satisfied by '
    '<b>{impossible_targets} records</b>, {extra} more than the impossible '
    'hostname count above: a multi-port host can carry one such record on '
    'one port while its OTHER port agrees dark on both fields, keeping the '
    'host itself out of the (host-grain, contained) count above even though '
    'this record is exactly as impossible.'
)

# RV06 EXEMPT (req 5): names the takeoverable rung's own population - how
# much of the census RDAP has actually checked - rather than warning about a
# number that could be misread. Stays visible in the rung's own
# `<div class="caveat danger">`, per D51's "coverage is the honest headline".
#
# RV11: the leading "Coverage first: RDAP has run on ... For N% ... no
# registration data at all." clause used to be duplicated HERE and, word for
# word, in `watch_reader.render_takeoverable_stage` - two independent authors
# of one sentence, each computing its own pct/absent_pct from the same two
# numbers. That shared clause now comes from `payload.coverage_figure` /
# `payload.render_coverage_caveat_html` (the one producer, the one consumer),
# rendered separately in `_fallback_coverage_stage_html` below; this template
# holds only the part that is genuinely unique to the no-watcher fallback.
_VERDICTS_FALLBACK_CAVEAT_TAIL = (
    "A name counts here if <b>any of its ports</b> carries a verdict, never just "
    "whichever port a host-grain view happens to represent it by. This reads the "
    "in-snapshot <code>verdicts</code> table directly — {registered} REGISTERED / "
    "{unregistered} UNREGISTERED / {inconclusive} INCONCLUSIVE — because the peer "
    "watcher has not written a run for this rung to read instead: {reason}"
)


def _overstatement_caveat_html(hosts):
    """RV06 MISLEADING-NUMBER: qualifies specific named hosts within the
    takeoverable count, not the count's own population - collapsed beside
    the count in render_body, never the exempt coverage sentence above it.

    D51/D14: the takeoverable count's own most severe caveat, DERIVED from
    `derivations.overstatement_candidates` rather than naming a fixed host -
    a census with no qualifying row renders nothing rather than a stale
    example (coppertruth.net just happens to be the real one, today)."""
    if not hosts:
        return ""
    named = ", ".join(f"<code>{_e(h)}</code>" for h in hosts[:-1])
    named = f"{named} and <code>{_e(hosts[-1])}</code>" if named else f"<code>{_e(hosts[-1])}</code>"
    verb, pronoun = ("carries", "it") if len(hosts) == 1 else ("carry", "they")
    return (
        f" And the count above overstates what is actionable: {named} {verb} a "
        f"takeoverable verdict yet this census's own probe currently finds "
        f"{pronoun} resolving and answering HTTP — not the abandoned target the "
        f"verdict implies. Registering {pronoun} would intercept no client, "
        f"since nothing points there any more."
    )


def _band_html(label, band, extra_html=""):
    """D67: `host_rows` and `probe_targets` are two DIFFERENT CLASSES at two
    different grains, never one population - rendering them side by side as
    "N hosts / M probe targets" (the pre-D67 shape) reads as one count split
    two ways, and for four real bands M exceeds every port the N hosts even
    own, which is an impossible reading of a single population. Each number
    now carries its own grain in words, on its own line, with an explicit
    "not a subset" disclaimer. `any_port_hosts` - "hosts with at least one
    port here", counted directly at the port grain, always >= host_rows - is
    surfaced too whenever it differs from the rollup count, because that gap
    is exactly what a band with more targets than host_rows means.

    RV04: `extra_html`, appended inside the same `div.v`, is the confidence
    pane's per-state breakdown - optional so this function's existing
    two-arg call sites (direct band inspection, no breakdown) are untouched.

    RV29: the two grain captions used to spell out "strongest port only" /
    "a separate class, not a subset of the hosts above" IN FULL on every one
    of the four bands - the same fixed sentence, repeated four times, was a
    real contributor to the page not fitting one screen. Shortened to the
    two words a reader needs (host grain / port grain, not a subset) - the
    full explanation of what those mean lives once, in this function's own
    docstring and in DASHBOARD.md, not on the page four times over."""
    host_rows = band["host_rows"]
    any_port_hosts = band["any_port_hosts"]
    targets = band["probe_targets"]
    any_note = (
        f' &middot; {_n(any_port_hosts)} any port here'
        if any_port_hosts != host_rows else ""
    )
    return (
        '<div class="band"><div class="k">{label}</div>'
        '<div class="v">{h} hosts <small>host grain{any_note}</small><br>'
        '{t} probe targets <small>port grain, not a subset</small>{extra}'
        '</div></div>'
    ).format(label=_e(label), h=_n(host_rows), any_note=any_note, t=_n(targets), extra=extra_html)


def _confidence_breakdown_html(states):
    """RV04: the mcp_state values folding into one confidence tier, replacing
    the dropped Access pane. Ordered by count desc (state name breaks ties)
    so the largest constituent state leads regardless of which fixture or
    snapshot set is loaded.

    RV29: collapsed behind a <details> - "raw mcp_state remains as the
    drill-down" (DASHBOARD.md) means exactly that, a drill-down, not
    always-open text; with every state's own gloss printed per band this was
    the single largest contributor to the confidence pane's height (over
    1,100px of the ~2,300px the whole page rendered at before this story)."""
    if not states:
        return ""
    n = len(states)
    items = "".join(
        f'<li><code>{_e(state)}</code> {_n(count)} probe targets '
        f'<small>{_e(derive.STATE_GLOSS.get(state, ""))}</small></li>'
        for state, count in sorted(states.items(), key=lambda kv: (-kv[1], kv[0]))
    )
    label = "mcp_state value" if n == 1 else "mcp_state values"
    return f'<details><summary>{n} {label} — show</summary><ul class="states">{items}</ul></details>'


# D36: mockup.html's four fixed swatch tokens (--b1..--b4), cycled if a
# census ever loads more than four runs at once.
_STRIP_COLORS = ("b1", "b2", "b3", "b4")


def _composition_strip_html(rows, expected_total):
    """The mockup's `.strip` colour bars + `.legend` swatches (mockup.html
    lines 166-175), keyed to the per-run composition of the deduplicated
    union. D53: mockup.html renders exactly ONE of these, on the "Seeded &
    probed" rung - D08/D36's original 'a strip under EACH stage' put the
    SAME bars (always summing to the header's whole-union total) under every
    rung's own, differently-scoped number, which reads as a decomposition of
    a figure it does not partition (a 797-target rung under a 65,659-wide
    bar). Every other rung now gets `_composition_xref`'s one-line pointer
    back to this one. The printed total is checked against `expected_total`
    (the header's own `probe_targets`) so a stale/hand-edited total can
    never render silently - `FunnelPartitionError` names the gap instead.

    RV06: the grain/re-partition explanation that used to follow the bars as
    its own `<p class="gloss">` (METHODOLOGY - every other rung's xref
    pointed back at it anyway) now lives once in `_COMPOSITION_METHODOLOGY`,
    in the how-to-read card at the top of the page."""
    if not rows:
        return ""
    total = sum(r["targets"] for r in rows)
    _assert_sum("composition", total, expected_total)
    bar_total = total or 1
    bars = "".join(
        f'<i style="width:{100 * r["targets"] / bar_total:.1f}%;'
        f'background:var(--{_STRIP_COLORS[i % len(_STRIP_COLORS)]})"></i>'
        for i, r in enumerate(rows)
    )
    legend = "".join(
        '<span><em style="background:var(--{color})"></em>{label} {n}</span>'.format(
            color=_STRIP_COLORS[i % len(_STRIP_COLORS)],
            label=_e(load.short_run_label(r["snapshot"])),
            n=_n(r["targets"]),
        )
        for i, r in enumerate(rows)
    )
    return f'<div class="strip">{bars}</div><div class="legend">{legend}</div>'


# D53: mockup.html's #funnel has exactly ONE `<div class="strip">`, on the
# "Seeded & probed" rung - not one per stage. Every other rung gets a
# one-line cross-reference instead of a repeated (and, for a filtered/scoped
# rung, actively misleading - it decomposes a total 82x larger than the
# rung's own number) copy of the same bar.
#
# D72: that cross-reference used to make ONE claim regardless of the rung -
# "the same...split applies to every rung on this page" - which is only true
# for a rung that partitions the EXACT SAME rows the strip does
# (mcp_confidence: its bands sum to the header's own probe_targets, the
# strip's own total). Every other rung (access, live/dark, takeoverable) is
# scoped to a proper SUBSET of the union, and a subset's own per-run shares
# are not obliged to match the whole union's - measured on the real census,
# the live/dark rung's split (3.9/30.7/14.9/50.4%) differs from the strip's
# (24.9/41.3/18.9/14.9%) by more than a point in every run. `_composition_xref`
# below picks between the two sentences below by actually comparing the
# rung's own per-run shares against the strip's, never by which rung it is -
# a rung that happens to become non-scoped on a future data shape gets the
# "same" sentence back automatically, and one that becomes scoped gets
# "differs" the same way.
#
# D97: the "same" sentence still carried D72's original universal quantifier
# ("applies to every rung ON THIS PAGE, not just its own count") even though
# _composition_xref only ever calls it for the ONE rung it just measured as
# matching - so the confidence rung's own true "same" claim sat three lines
# above three other rungs' "differs" wording, asserting X and not-X on one
# render. The sentence now quantifies over nothing but the rung it is
# actually printed under.
# RV06: NOT itself classified misleading-number/methodology/neither - this
# is the pointer THROUGH which req 2 ("no number loses its caveat") holds
# for the composition strip's own methodology once `_COMPOSITION_METHODOLOGY`
# moved out from directly beneath it. Each non-seed rung keeps one of these
# short, unconcatenated - merging them into the how-to-read block too would
# lose which specific comparison ("same" vs "differs") applies to THIS rung.
_COMPOSITION_XREF_SAME = (
    '<p class="gloss">Per-run composition: see the <b>Seeded &amp; probed</b> '
    "rung above — this rung's own per-run split matches that one (see the "
    "query below to confirm it for this rung specifically).</p>"
)
_COMPOSITION_XREF_DIFFERS = (
    '<p class="gloss">Per-run composition: see the <b>Seeded &amp; probed</b> '
    "rung above for the deduplicated-union split — this rung is scoped to a "
    "subset of it, and its own per-run split differs from that one (see the "
    "query below for this rung's own per-run counts).</p>"
)


def _composition_pct_by_snapshot(rows):
    total = sum(r["targets"] for r in rows)
    if not total:
        return {}
    return {r["snapshot"]: 100.0 * r["targets"] / total for r in rows}


def _composition_differs(strip_rows, rung_rows, tol=1.0):
    """True unless `rung_rows` (composition()-shaped, scoped to one rung's
    own population) splits the loaded runs in the same proportions as
    `strip_rows` (the seed rung's own, whole-union composition) - within
    `tol` percentage points on every loaded snapshot. An empty/all-zero rung
    (no row of its own population survives in this DB) has no split to
    compare and is treated as differing rather than silently claiming
    sameness it cannot support."""
    rung_pct = _composition_pct_by_snapshot(rung_rows)
    if not rung_pct:
        return True
    strip_pct = _composition_pct_by_snapshot(strip_rows)
    snapshots = set(strip_pct) | set(rung_pct)
    return any(abs(strip_pct.get(s, 0.0) - rung_pct.get(s, 0.0)) > tol for s in snapshots)


def _composition_xref(strip_rows, rung_rows):
    return _COMPOSITION_XREF_DIFFERS if _composition_differs(strip_rows, rung_rows) else _COMPOSITION_XREF_SAME


def _stage_html(title, subtitle, val_html):
    return (
        '<div class="stage"><div class="lab"><div class="t">{title}</div>'
        '<div class="s">{subtitle}</div></div><div class="val">{val}</div></div>'
    ).format(title=_e(title), subtitle=_e(subtitle), val=val_html)


def _watch_absence_reason(watch_dir):
    """None if `watch_dir` has at least one discoverable watch run;
    otherwise a caveat sentence naming exactly one of three distinguishable
    absence causes. A reader must never see the same "no data" shrug for
    "nobody pointed this deployment at a watch dir", "the path given
    doesn't exist yet", and "the directory exists but the watcher hasn't
    written a run into it" - those are different facts about the world."""
    if not watch_dir:
        return (
            "<b>Not configured</b> — no <code>--watch-dir</code> was given, so the "
            "peer watcher (watch.py) has not been wired up to this deployment at all."
        )
    if not os.path.isdir(watch_dir):
        return (
            f"<b>Directory absent</b> — {_e(watch_dir)} does not exist on disk. The "
            "peer watcher has not written a run at this path yet."
        )
    if not watch_reader.discover_dates(watch_dir):
        return (
            f"<b>Configured but empty</b> — {_e(watch_dir)} exists and carries no "
            "watch/&lt;date&gt;.json run yet."
        )
    return None


def _takeoverable_stage_html(conn, watch_dir, strip_rows, meta=None):
    total_names = header_counts(conn)["names"]
    reason = _watch_absence_reason(watch_dir)
    if reason:
        # RV30: `meta` is `build_payload`'s own `_takeoverable_figure` return
        # - on a snapshot with no watch/<date>.json run, both that call and
        # this one used to independently re-run `rdap_coverage_from_verdicts`/
        # `takeoverable_from_verdicts` (measured ~0.14s doubled to ~0.28s on
        # the real census). Passing the already-queried dicts through avoids
        # the second pass; a caller with no payload (`render_body` direct
        # callers, tests) still gets a correct answer by recomputing.
        fallback = meta.get("fallback") if meta else None
        takeover = meta.get("takeover") if meta else None
        return _fallback_coverage_stage_html(
            conn, total_names, reason, strip_rows, fallback=fallback, takeover=takeover,
        )
    run = watch_reader.load_run(watch_dir)
    fallback = derivations.rdap_coverage_from_verdicts(conn)
    # D72: this rung's own population is the watcher's dark rows (takeoverable
    # + dark_not_takeoverable, watch_reader.all_dark_rows) - not the whole
    # union the strip splits - so its own per-run shares are compared against
    # the strip's rather than assumed to match it.
    hosts = sorted({r["host"] for r in watch_reader.all_dark_rows(run) if r.get("host")})
    composition_html = _composition_xref(strip_rows, _host_scoped_composition(conn, hosts))
    # RV20: `sources_by_host` replaces the retired `provenance` filter - the
    # per-family source set (RV19) for every host this rung's table renders,
    # so a takeoverable row's actionability is reachable directly from it.
    sources_by_host = derivations.source_families_by_host(conn, hosts)
    # RV22: a narrow, source-independent signal for "this name looks like a
    # scanner's reverse-DNS label, never anything anyone published" - see
    # derivations.scanner_ptr_label_candidates and DASHBOARD.md's RV22
    # section for the measured false-positive discussion. Absence from this
    # set is not evidence of the opposite; it only ever adds a caveat.
    scanner_label_hosts = derivations.scanner_ptr_label_candidates(conn, hosts)
    return watch_reader.render_takeoverable_stage(
        run, total_names, sources_by_host=sources_by_host, composition_html=composition_html,
        verdicts_fallback=fallback, scanner_label_hosts=scanner_label_hosts,
    )


def _fallback_coverage_stage_html(conn, total_names, reason, strip_rows, fallback=None, takeover=None):
    """The Takeoverable rung when no watch/<date>.json run exists yet - D41:
    the question is not unmeasured just because the watcher hasn't run.
    Stage 4's own verdict already sits in this snapshot's `verdicts` table
    (joined into `inventory` at the port grain by inventory.py; D47: read at
    the NAME grain from there, never from the `inventory_host_derived`
    roll-up, which can hide a verdict on a port it didn't keep as the
    host's representative), so this rung falls back to THAT coverage rather
    than printing "Coverage: UNKNOWN" while /targets answers the same
    question from the same DB. `reason` (one of the three watcher-absence
    causes) is still named, because the watcher run and the in-snapshot
    fallback are two different sources and a reader must be told which one
    produced the number on screen.

    D51: this rung previously showed the RDAP coverage figure ALONE, with no
    takeoverable count at all, captioned "read from the watcher" though it
    never reads the watcher - both fixed here, and the caption instead names
    the table it actually reads.

    RV20: this branch renders no per-row table at all (only the count), so
    the retired `provenance` axis never had anything to reach a row's source
    set from here - unlike `watch_reader.render_takeoverable_stage`'s own
    table, which now carries a Sources column instead."""
    fallback = derivations.rdap_coverage_from_verdicts(conn) if fallback is None else fallback
    checked = fallback["checked"]
    coverage = payload.coverage_figure(checked, total_names)
    caveat = (
        payload.render_coverage_caveat_html(coverage) + " "
        + _VERDICTS_FALLBACK_CAVEAT_TAIL.format(
            registered=_n(fallback["registered"]), unregistered=_n(fallback["unregistered"]),
            inconclusive=_n(fallback["inconclusive"]), reason=reason,
        )
    )
    # RV06: the coverage sentence above is EXEMPT (names this rung's own
    # population, D51) and stays visible; the overstatement caveat
    # collapses into one <details> naming the takeoverable count it
    # qualifies, nested inside the same `<div class="caveat danger">` so
    # the coverage sentence still reads as one continuous statement.
    takeover = derivations.takeoverable_from_verdicts(conn) if takeover is None else takeover
    extra_caveat_html = _overstatement_caveat_html(derivations.overstatement_candidates(conn))
    if extra_caveat_html:
        caveat += _collapsed_caveat_html(
            f'What the {_n(takeover["takeoverable"])} figure above doesn\'t show',
            extra_caveat_html,
        )

    # D72: this rung's own population is every host stage 4 ever judged
    # (derivations.judged_takeoverable_hosts) - a proper subset of the whole
    # union the strip splits, so its own per-run shares are compared against
    # the strip's rather than assumed to match it.
    hosts = derivations.judged_takeoverable_hosts(conn)
    composition_html = _composition_xref(strip_rows, _host_scoped_composition(conn, hosts))
    return (
        '<div class="stage"><div class="lab"><div class="t">Takeoverable</div>'
        '<div class="s">read from this snapshot\'s own verdicts, not the watcher'
        '</div></div><div class="val">'
        '<div class="big"><a href="/targets?takeover=takeoverable">'
        f'{_n(takeover["takeoverable"])}</a> <small>of {_n(takeover["judged"])} '
        'judged</small></div>'
        f'{composition_html}'
        f'<div class="caveat danger">{caveat}</div></div></div>'
    )


def _takeoverable_figure(conn, watch_dir, total_names):
    """RV12: the takeoverable rung's own headline `payload.Figure` - `value`
    is the takeoverable count, `population`/`caveat` come from the SAME
    `payload.coverage_figure` call the actual rendered stage uses (either
    `watch_reader.render_takeoverable_stage` or this module's own
    `_fallback_coverage_stage_html`), over the same `checked`/`total` pair -
    never a second, independently-computed coverage sentence. The per-row
    table and its own overstatement/scanner-label caveats stay
    `watch_reader`'s (D14's) own contract - out of "funnel and PaaS
    payloads", this story's own scope."""
    reason = _watch_absence_reason(watch_dir)
    if reason:
        fallback = derivations.rdap_coverage_from_verdicts(conn)
        takeover = derivations.takeoverable_from_verdicts(conn)
        coverage = payload.coverage_figure(fallback["checked"], total_names)
        figure = payload.Figure(
            value=takeover["takeoverable"],
            population=f"{_n(takeover['judged'])} judged — {coverage.population}",
            caveat=coverage.caveat,
        )
        return figure, {
            "source": "verdicts_fallback", "reason": reason,
            "fallback": fallback, "takeover": takeover,
        }
    run = watch_reader.load_run(watch_dir)
    checked, total = watch_reader.coverage_stats(run, total_names)
    coverage = payload.coverage_figure(checked, total)
    dark_rows = watch_reader.all_dark_rows(run)
    figure = payload.Figure(
        value=len(run.get("takeoverable", [])),
        population=(
            f"{_n(run.get('dark', len(dark_rows)))} dark names judged · "
            f"{_n(run.get('names_watched', 0))} watched — {coverage.population}"
        ),
        caveat=coverage.caveat,
    )
    return figure, {"source": "watcher", "reason": None}


def build_payload(conn, watch_dir=None):
    """RV12: every figure the funnel + PaaS-breakdown page displays, as
    `payload.Figure`s with plain-text `population`/`caveat` - RV11's
    contract applied to the hardest, prose-heaviest module
    (dashboard-review.md, 2026-08-24). Each Figure's plain text is
    `payload.plain_text`-derived from the exact HTML sentence
    `render_payload` goes on to emit for it (the same template constant or
    builder function, e.g. `_tier_sentence_html`/`_DARK_WIDE_GLOSS`) - one
    producer, never two independent authors of the same fact.

    `render_body` is `render_payload(conn, build_payload(conn, watch_dir),
    watch_dir)` - every raw query result here (header, confidence bands,
    dark stage, disagreement, composition, mcp_open rates) is threaded
    through to `render_payload` rather than re-queried there. The evidence-
    tier card, part of the same findings section, stays out of scope - this
    story's title and requirements name "funnel and PaaS payloads" only."""
    header = header_counts(conn)
    conf_bands = confidence_bands(conn, header["host_rows"], header["probe_targets"])
    conf_breakdown = confidence_state_breakdown(conn, conf_bands)
    dark_card = derivations.dark_definitions(conn)
    dark = {row[0]: {"hostnames": row[1], "probe_targets": row[2]} for row in dark_card.rows}
    narrow = dark.get("narrow", {"hostnames": 0, "probe_targets": 0})
    wide = dark.get("wide", {"hostnames": 0, "probe_targets": 0})

    disagreement_card = derivations.dark_field_disagreement(conn)
    disagreement = {
        row[0]: {"hostnames": row[1], "probe_targets": row[2]} for row in disagreement_card.rows
    }
    _empty_band = {"hostnames": 0, "probe_targets": 0}
    disagreement_status = disagreement.get("resolution_status", _empty_band)
    disagreement_field = disagreement.get("host_dark_reason", _empty_band)
    disagreement_gap = disagreement.get("disagreement", _empty_band)
    disagreement_impossible = disagreement.get("impossible_handshake_marked_dark", _empty_band)
    impossible_extra = disagreement_impossible["probe_targets"] - disagreement_impossible["hostnames"]
    impossible_targets_note = (
        _IMPOSSIBLE_TARGETS_NOTE.format(
            impossible_targets=_n(disagreement_impossible["probe_targets"]),
            extra=_n(impossible_extra),
        )
        if impossible_extra > 0 else ""
    )

    strip_rows = composition(conn)
    seedless_gap = derivations.seedless_state_reconciliation(conn)["distinct_count"]
    state_distinct = header["probe_targets"] + seedless_gap

    name_vs_ip_html = _NAME_VS_IP_METHODOLOGY.format(reason=inventory.IP_EXCLUSION_REASON)
    probe_targets_html = _PROBE_TARGETS_METHODOLOGY.format(
        state_distinct=_n(state_distinct), gap=_n(seedless_gap),
    )
    header_figures = {
        "names": payload.Figure(
            value=header["names"],
            population=f"{_n(header['host_rows'])} host rows total (names + IP-keyed hosts)",
            caveat=payload.plain_text(name_vs_ip_html),
        ),
        "ip_hosts": payload.Figure(
            value=header["ip_hosts"],
            population=f"{_n(header['host_rows'])} host rows total (names + IP-keyed hosts)",
            caveat=payload.plain_text(name_vs_ip_html),
        ),
        "probe_targets": payload.Figure(
            value=header["probe_targets"],
            population=f"{_n(header['host_rows'])} host rows",
            caveat=payload.plain_text(probe_targets_html),
        ),
    }

    reason_split_card = derivations.dark_narrow_reason_split(conn)
    reason_split_hostnames = {row[0]: row[1] for row in reason_split_card.rows}
    no_dns_hostnames = reason_split_hostnames.get("NO_DNS", 0)
    dangling_hostnames = reason_split_hostnames.get("DANGLING_CNAME", 0)
    _assert_sum("dark narrow reason split", no_dns_hostnames + dangling_hostnames, narrow["hostnames"])
    multiplier = round(wide["hostnames"] / narrow["hostnames"], 1) if narrow["hostnames"] else 0.0

    confidence_figures = {}
    for band in _CONFIDENCE_ORDER:
        if band not in conf_bands:
            continue
        b = conf_bands[band]
        sentence_html = _tier_sentence_html(band, conf_breakdown.get(band, {}))
        population = f"{_n(b['host_rows'])} host rows (strongest port only)"
        if b["any_port_hosts"] != b["host_rows"]:
            population += f" · {_n(b['any_port_hosts'])} hosts have any port here"
        confidence_figures[band] = payload.Figure(
            value=b["probe_targets"], population=population, caveat=payload.plain_text(sentence_html),
        )

    # RV12 fix (verifier fail): the two collapsed <details> the renderer
    # shows for this rung each open with a SUMMARY heading, and that heading
    # is as much a displayed sentence as the body underneath it - both are
    # built here, once, and threaded through `payload_["dark"]` so
    # render_payload consumes them rather than re-authoring the same two
    # headings itself (the original bug: the headings existed only in the
    # renderer and never reached `dark_figure.caveat` at all).
    dark_wide_summary_html = (
        f'"Dark" has two definitions, {multiplier}&times; apart — '
        f'{_n(narrow["hostnames"])} narrow vs {_n(wide["hostnames"])} wide'
    )
    dark_wide_gloss_html = _DARK_WIDE_GLOSS.format(
        no_dns_hostnames=_n(no_dns_hostnames), dangling_hostnames=_n(dangling_hostnames),
        wide_hostnames=_n(wide["hostnames"]), wide_targets=_n(wide["probe_targets"]), multiplier=multiplier,
    )
    disagreement_summary_html = (
        f'Two upstream fields disagree on which names are dark — '
        f'{_n(disagreement_status["hostnames"])} vs {_n(disagreement_field["hostnames"])}'
    )
    disagreement_caveat_html = _DARK_FIELD_DISAGREEMENT_CAVEAT.format(
        status_hostnames=_n(disagreement_status["hostnames"]), field_hostnames=_n(disagreement_field["hostnames"]),
        disagree_hostnames=_n(disagreement_gap["hostnames"]), impossible_hostnames=_n(disagreement_impossible["hostnames"]),
        impossible_targets_note=impossible_targets_note,
    )
    dark_figure = payload.Figure(
        value=narrow["hostnames"],
        population=f"{_n(narrow['probe_targets'])} probe targets",
        # No separator between fragments: `_collapsed_caveat_html` butts
        # `</summary>` straight up against `<p>` and `</details>` straight up
        # against the next `<details>` with zero raw whitespace between them
        # in the actual markup, so this is what tag-stripping the real render
        # produces too - a literal space here would make this NOT be the true
        # substring of the rendered page's text (RV12's own AC1 failure).
        caveat="".join(
            payload.plain_text(fragment) for fragment in (
                dark_wide_summary_html, dark_wide_gloss_html,
                disagreement_summary_html, disagreement_caveat_html,
            )
        ),
    )

    takeoverable_figure, takeoverable_meta = _takeoverable_figure(conn, watch_dir, header["names"])
    paas_zone = _paas_zone_payload(conn)
    paas_zone_by_source = _paas_zone_by_source_payload(conn)
    paas_zone_figure = payload.Figure(
        value=paas_zone["_open_total"],
        population=f"{_n(paas_zone['_probed_total'])} probed across {_n(paas_zone['_zone_count'])} watchlist zones",
        caveat=payload.plain_text(paas_zone["caveat"]),
    )
    paas_zone_by_source_figure = payload.Figure(
        value=paas_zone_by_source["_overlap"],
        population=f"{_n(paas_zone_by_source['_family_count'])} source families",
        caveat=payload.plain_text(paas_zone_by_source["caveat"]),
    )

    payload.assert_no_html({
        "header": header_figures,
        "confidence": confidence_figures,
        "dark": dark_figure,
        "takeoverable": takeoverable_figure,
        "paas_zone": paas_zone_figure,
        "paas_zone_by_source": paas_zone_by_source_figure,
    })

    return {
        "header": header,
        "header_figures": header_figures,
        "composition": strip_rows,
        "confidence_bands": conf_bands,
        "confidence_state_breakdown": conf_breakdown,
        "confidence": confidence_figures,
        "dark": {
            "narrow": narrow, "wide": wide, "figure": dark_figure,
            "wide_summary_html": dark_wide_summary_html, "wide_gloss_html": dark_wide_gloss_html,
            "disagreement_summary_html": disagreement_summary_html,
            "disagreement_caveat_html": disagreement_caveat_html,
        },
        "disagreement": {
            "resolution_status": disagreement_status, "host_dark_reason": disagreement_field,
            "disagreement": disagreement_gap, "impossible": disagreement_impossible,
        },
        "reason_split": {"no_dns": no_dns_hostnames, "dangling_cname": dangling_hostnames},
        "sql": {
            "dark_card": dark_card.sql, "reason_split_card": reason_split_card.sql,
            "disagreement_card": disagreement_card.sql,
        },
        "seedless_gap": seedless_gap,
        "state_distinct": state_distinct,
        "takeoverable": takeoverable_figure,
        "takeoverable_meta": takeoverable_meta,
        "paas_zone": paas_zone,
        "paas_zone_figure": paas_zone_figure,
        "paas_zone_by_source": paas_zone_by_source,
        "paas_zone_by_source_figure": paas_zone_by_source_figure,
    }


def render_body(conn, watch_dir=None):
    """The full `<section id="funnel">` body - now `render_payload(conn,
    build_payload(conn, watch_dir), watch_dir)`; see there for what still
    reads `conn` directly (the takeoverable rung's own per-row table, D14/
    `watch_reader`'s contract, and the evidence-tier card, out of this
    story's scope)."""
    return render_payload(conn, build_payload(conn, watch_dir), watch_dir)


def render_payload(conn, payload_, watch_dir=None):
    """Consumes `build_payload`'s already-queried values to build the exact
    same `<section id="funnel">` HTML `render_body` always has - RV04: the
    Access pane that used to sit between mcp_confidence and live/dark is
    gone - `access` is a pure function of the same `mcp_state` column
    mcp_confidence already renders, so the confidence pane's own per-state
    breakdown carries it now."""
    header = payload_["header"]
    names, ip_hosts, host_rows, probe_targets = (
        header["names"], header["ip_hosts"], header["host_rows"], header["probe_targets"]
    )

    conf_bands = payload_["confidence_bands"]
    conf_breakdown = payload_["confidence_state_breakdown"]
    narrow = payload_["dark"]["narrow"]
    wide = payload_["dark"]["wide"]

    strip_rows = payload_["composition"]
    composition_html = _composition_strip_html(strip_rows, probe_targets)

    # /runs counts state's own distinct (host,port) grain, which `inventory`
    # (this header's own `probe_targets`) is always a strict subset of - the
    # gap is exactly the seed-less rows (derivations.seedless_state_
    # reconciliation, itself never scanning `state` directly - see there).
    seedless_gap = payload_["seedless_gap"]
    state_distinct = payload_["state_distinct"]

    # RV29: the two grain glosses (IP-exclusion, probe-target-vs-server) used
    # to live only in the deleted "how to read this page" card - shortened
    # and rendered right here instead, so the seed rung's own number keeps
    # its caveat adjacent rather than losing it. Identical text (via the same
    # METHODOLOGY constants build_payload formats for header_figures'
    # caveats) to what the JSON API reports for these same figures - the
    # RV14 contract requires it appear verbatim in this rendered HTML.
    name_vs_ip_gloss = _NAME_VS_IP_METHODOLOGY.format(reason=inventory.IP_EXCLUSION_REASON)
    probe_targets_gloss = _PROBE_TARGETS_METHODOLOGY.format(
        state_distinct=_n(state_distinct), gap=_n(seedless_gap),
    )
    composition_gloss = _COMPOSITION_METHODOLOGY.format(total=_n(probe_targets))
    seed_val = (
        f'<div class="big">{_n(names)} names <small>&middot; {_n(ip_hosts)} IP-keyed hosts '
        f'&middot; {_n(probe_targets)} probe targets</small></div>'
        f'{composition_html}'
        # RV29: one paragraph, not three - each sentence is still complete
        # and independently required (RV14's JSON/HTML contract checks each
        # substring on its own), merging them only cuts the between-paragraph
        # margins one screen has no room for.
        f'<p class="gloss">{name_vs_ip_gloss} {probe_targets_gloss} {composition_gloss}</p>'
    )

    # RV05: the pane's own header - which population it is scoped to
    # (MCP-positive) and the count excluded from it (the NONE tier) - so the
    # scoping is visible without reading a paragraph. `mcp_positive_targets`
    # is true by construction (confidence_bands() above already asserts these
    # bands sum to `probe_targets`); the _assert_sum below is a regression
    # guard against a future band being dropped from _CONFIDENCE_ORDER's sum,
    # not an independent cross-table check (same distinction D74 draws for
    # confidence_bands' own host_rows assert).
    none_targets = conf_bands.get("NONE", {"probe_targets": 0})["probe_targets"]
    mcp_positive_targets = sum(
        conf_bands[b]["probe_targets"] for b in ("CONFIRMED", "PROBABLE", "INDICATED") if b in conf_bands
    )
    _assert_sum("mcp_confidence pane header", mcp_positive_targets + none_targets, probe_targets)
    conf_header_html = (
        f'<div class="big">{_n(mcp_positive_targets)} MCP-positive probe targets '
        f'<small>&middot; {_n(probe_targets)} probed &middot; {_n(none_targets)} carry no '
        f'MCP evidence (<b>None</b> tier, below)</small></div>'
    )

    conf_val = (
        conf_header_html
        + '<div class="bands">'
        + "".join(
            _band_html(
                derive.CONFIDENCE_LABELS[band], conf_bands[band],
                _tier_sentence_html(band, conf_breakdown.get(band, {}))
                + _confidence_breakdown_html(conf_breakdown.get(band, {})),
            )
            for band in _CONFIDENCE_ORDER if band in conf_bands
        )
        + "</div>"
        # D72: mcp_confidence's bands partition the SAME rows the strip does
        # (asserted above against the header's own host_rows/probe_targets)
        # - comparing strip_rows against itself is trivially "same", kept
        # dynamic rather than hardcoded so a future scoped confidence band
        # would flip this automatically.
        + _composition_xref(strip_rows, strip_rows)
        # RV29: D35's "read as counts, never as rates" rule (and its worked
        # per-arm example) used to live in the deleted preamble card - it is
        # about this pane's own numbers, so it renders here now, shortened.
        + f'<p class="gloss">{_RATES_METHODOLOGY.format(example=_mcp_open_rate_example_html(conn))}</p>'
    )

    # RV06: both caveats below are MISLEADING-NUMBER, qualifying this rung's
    # own headline ("N hostnames dark") - collapsed, each summary naming the
    # figure it qualifies (req 2/4), rather than sitting as open prose.
    # RV12: summary heading AND body come from `payload_["dark"]` (built once
    # in `build_payload`, and folded into `dark_figure.caveat` in the same
    # order they render here) - this renderer never re-authors either
    # sentence, so the payload's caveat text is always a true prefix of what
    # the page shows.
    dark_val = (
        f'<div class="big">{_n(narrow["hostnames"])} hostnames dark <small>&middot; '
        f'{_n(narrow["probe_targets"])} probe targets</small></div>'
        f'{_composition_xref(strip_rows, dark_narrow_composition(conn))}'
        + _collapsed_caveat_html(
            payload_["dark"]["wide_summary_html"],
            f'<p>{payload_["dark"]["wide_gloss_html"]}</p>',
        )
        + _collapsed_caveat_html(
            payload_["dark"]["disagreement_summary_html"],
            f'<p>{payload_["dark"]["disagreement_caveat_html"]}</p>',
        )
    )

    query_details = (
        "<details><summary>show the query</summary><pre>"
        f"{_e(HEADER_SQL)};\n{_e(COMPOSITION_SQL)};\n{_e(CONFIDENCE_HOST_ROWS_SQL)};\n"
        f"{_e(CONFIDENCE_TARGETS_SQL)};\n{_e(CONFIDENCE_ANY_PORT_HOSTS_SQL)};\n"
        f"{_e(CONFIDENCE_STATE_BREAKDOWN_SQL)};\n"
        f"{_e(payload_['sql']['dark_card'])};\n{_e(payload_['sql']['reason_split_card'])};\n"
        f"{_e(payload_['sql']['disagreement_card'])};\n{_e(MCP_OPEN_RATE_BY_ARM_SQL)};\n"
        f"{_e(derivations.SEEDLESS_STATE_SQL)};\n{_e(derivations.RDAP_COVERAGE_FROM_VERDICTS_SQL)};\n"
        f"{_e(DARK_NARROW_COMPOSITION_SQL)};\n"
        f"{_e(derivations.JUDGED_TAKEOVERABLE_HOSTS_SQL)};\n{_e(HOST_SCOPED_COMPOSITION_SQL_SHAPE)}"
        "</pre></details>"
    )

    body = cards.render_raw_card(
        _stage_html("Seeded & probed", "every target any run reached", seed_val)
        + _stage_html("MCP confidence", "what our own probe concluded", conf_val)
        + _stage_html("Live / dark", "narrow definition", dark_val)
        + _takeoverable_stage_html(conn, watch_dir, strip_rows, payload_["takeoverable_meta"])
        + query_details
    )
    funnel_section = (
        '<section id="funnel"><h2>The funnel '
        '<span class="n">deduplicated union &middot; latest observation wins &middot; counts only</span></h2>'
        + body
        + "</section>"
    )
    # RV29: "the funnel fits one screen with no scrolling" - the four
    # questions above are that screen. "What this census found" (PaaS zone /
    # evidence-tier findings) answers none of them; it stays on this same
    # page (nothing here is deleted) but closed by default, so it costs one
    # summary line of height until a reader actually opens it, rather than
    # the several screens' worth of cards and SQL it holds.
    page = funnel_section + (
        '<details class="findings-collapse">'
        '<summary>PaaS-zone and evidence-tier findings — click to expand</summary>'
        f'{_findings_section_html(conn, payload_["paas_zone"], payload_["paas_zone_by_source"])}'
        '</details>'
    )
    # D43: this used to run over `body` (the stage card) only, so a pooled
    # rate landing in the findings section below it - PaaS zone / evidence
    # tier cards, both hand-built HTML this same module renders - would
    # sail through unseen. Checked over the whole page now.
    _assert_no_pooled_percentage(page, loaded_arms=set(_arm_run_counts(conn)))
    return page


_PAAS_ZONE_MEANING = (
    "Open MCP servers concentrate in the PaaS zones this census watches for. \"Seeded "
    "&amp; probed\" is one column, not two, because on this census the seeded and "
    "probed populations of a zone are the same set. A zero row means this census never "
    "looked there only for a zone with Seeded &amp; probed = 0; for a zone that WAS "
    "probed, a zero means it looked and found none, never that the zone is empty."
)
# D87: the base string used to open with an UNCONDITIONAL "a zero here means never
# looked", true only for a zone whose Probed cell is 0. Three real watchlist zones
# (cloudfront.net, elasticbeanstalk.com, icontainer.run) are probed, MCP-present and
# carry a zero in the Open column - the census looked there and found none, the
# opposite of "never looked". Split into the two clauses the two row shapes actually
# need; neither clause enumerates a zone name, so it stays true for whichever rows
# land in either bucket on a given render.
_PAAS_ZONE_NEVER_LOOKED_CLAUSE = (
    "<b>A zero here means this census never looked</b>, not that the zone is empty — "
    "but only for a row whose Seeded &amp; probed cell is 0."
)
_PAAS_ZONE_LOOKED_ZERO_CLAUSE = (
    "For a zone this census DID probe (Seeded &amp; probed &gt; 0), a zero in a later "
    "column means the opposite: it looked there and found none — checked, clean, not "
    "unexamined."
)
_PAAS_ZONE_CAVEAT = (
    f"{_PAAS_ZONE_NEVER_LOOKED_CLAUSE} {_PAAS_ZONE_LOOKED_ZERO_CLAUSE} "
    "Zones are always rendered even at zero, because a zone missing from a table reads "
    "as \"checked, clean\". Every column here is counted by distinct host name (host "
    "grain, not probe targets), and \"Open\" is the same access='OPEN' STATE as "
    "<code>mcp_state</code>'s <code>MCP_OPEN</code> or <code>MCP_OPEN_UNCONFIRMED</code> "
    "on <code>/targets</code>, never <code>MCP_OPEN</code> alone. Its COUNT can still "
    "differ from that: this column counts a host if ANY of its ports is OPEN, while "
    "/targets rolls each host up to its single strongest port and reads OPEN only when "
    "that port itself is OPEN — a host whose open port is shadowed by a stronger "
    "auth-gated port elsewhere counts here but not there."
)
_PAAS_ZONE_HEADERS = ["Zone", "Seeded & probed", "MCP present", "Open", "Seen by"]

# RV19: arm and source answer different questions ("which run saw it" versus
# "which source vouched for it") and conflating them was the defect this
# story fixes - both cards state which question they're answering, in these
# exact matched terms, so the contrast reads regardless of which branch of
# either card's heading rendered.
_PAAS_ARM_VS_SOURCE_LABEL = (
    "This progression answers <b>which run saw it</b>. The per-source breakdown "
    "further down answers a different question, <b>which source vouched for it</b>."
)
_PAAS_SOURCE_VS_ARM_LABEL = (
    "This is the per-source view, answering <b>which source vouched for it</b> - kept "
    "distinct from the per-arm progression above, which answers <b>which run saw it</b>."
)


def _paas_zone_seed_probe_note(unprobed, seedless, seed_rows, distinct_targets):
    """RV07: the queried facts behind naming the renamed column "Seeded &
    probed" rather than picking one of the two readings the old "Probed"
    label invited. Every figure here is queried (unprobed_seed / seedless_
    state / a raw seed count), never a literal, so a future snapshot that
    breaks either identity changes this sentence on its own rather than
    leaving a stale claim on the page.

    `unprobed` (derivations.unprobed_seed_count): seed rows with no matching
    state row - 0 today. `seedless` (derivations.seedless_state_
    reconciliation's distinct_count): the INVERSE gap, state rows with no
    matching seed row - 19 today - reported so the panel never implies the
    reverse identity (RV07's own acceptance criterion). `seed_rows` vs
    `distinct_targets`: the raw seed-row count is higher than the
    deduplicated target count whenever a target is seeded by more than one
    loaded snapshot - explained here so a reader comparing the seed file's
    line count to this table does not read the gap as missing targets."""
    if unprobed == 0:
        identity = "every seeded target was probed (0 seeded-but-unprobed)"
    else:
        identity = f"{unprobed:,} seeded target{'s' if unprobed != 1 else ''} were never probed at all"
    if seedless == 0:
        reverse = "the reverse also holds: no probed target here lacks a seed record"
    else:
        reverse = (
            f"the reverse identity does NOT hold: {seedless:,} probed target"
            f"{'s' if seedless != 1 else ''} across this census carry no seed record at all"
        )
    if seed_rows == distinct_targets:
        rows_note = (
            f"the seed file's {seed_rows:,} rows and the {distinct_targets:,} distinct "
            "targets they resolve to are the same count here"
        )
    else:
        gap = seed_rows - distinct_targets
        rows_note = (
            f"the seed file holds {seed_rows:,} rows against {distinct_targets:,} "
            f"distinct targets — the {gap:,} extra rows are the SAME target seeded "
            "again by a later snapshot, never a target that went missing"
        )
    return (
        f"\"Seeded &amp; probed\" is one column, not two: {identity} — and {reverse}. "
        f"Separately, {rows_note}."
    )


def _join_and(items):
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


def _paas_zone_caveat(rows, loaded_arms):
    """D63: mockup.html:261-264 ties the "never looked" caveat to specific
    zones ("deno.dev and glitch.me are absent from every Censys-sourced
    arm"), which the shipped caveat dropped entirely - and a hardcoded
    two-name literal would now be wrong anyway, since a third zone
    (streamlit.app) has since joined the zero-seen set. Named from the SAME
    `rows` the table itself renders, so the sentence tracks whichever zones
    actually carry 'not seeded by any arm' on this render, however many
    there are.

    D101: the "every Censys-sourced arm" wording it landed with was itself a
    stale literal from when the census had only Censys arms - `seen_by`
    defaults to 'not seeded by any arm' only when a zone has NO row under
    ANY loaded arm in `inventory_derived`, registry included, so the claim
    silently excused whichever arm the reader assumed "Censys-sourced"
    didn't cover. `loaded_arms` is the same `_arm_run_counts` query the
    pooled-percentage guard already runs, so the named set is exactly the
    arms this render actually has loaded - a new arm changes the sentence,
    a literal cannot satisfy it."""
    zero_zones = [row[0] for row in rows if row[4] == "not seeded by any arm"]
    if not zero_zones:
        return _PAAS_ZONE_CAVEAT
    named = _join_and([f"<code>{_e(z)}</code>" for z in zero_zones])
    verb = "is" if len(zero_zones) == 1 else "are"
    arm_names = _join_and([f"<code>{_e(a)}</code>" for a in sorted(loaded_arms)])
    return (
        f"{_PAAS_ZONE_CAVEAT} {named} {verb} absent from every loaded arm "
        f"({arm_names}), which is a property of the seed and not a finding "
        "about the platform."
    )


def _seen_by_pill_variant(seen_by):
    """D42: `seen_by` is composed text (however many arms matched a zone,
    e.g. "web + registry"), not a small fixed enum - so the variant is
    chosen by SHAPE, not a value lookup: a zero-arm zone is the cautionary
    case (amber), more than one arm is the unremarkable/common case (grey),
    and a single arm renders bare - exactly the mockup's three example rows
    (workers.dev "registry only" bare, azurecontainerapps.io "web +
    registry" grey, deno.dev "not seeded by any arm" amber)."""
    if seen_by == "not seeded by any arm":
        return "g"
    if " + " in seen_by:
        return "m"
    return ""


_EVIDENCE_MEANING = (
    "These are not failures — a seed source flagged a marker that describes a mention "
    "of MCP, not a running endpoint."
)
_EVIDENCE_HEADERS = ["What the source actually saw", "Tier", "Targets"]

# D42: mirrors the mockup's evidence-tier table exactly - low/medium/high
# rendered "m"/"g"/"r" (weakest to strongest seed evidence). "untiered"
# (evidence with no tier prefix at all, e.g. a censys_web aggregate marker)
# is its own bucket, not a weaker tier, so it renders bare rather than
# guessed onto the ladder.
_EVIDENCE_TIER_PILL = {"low": "m", "medium": "g", "high": "r", "untiered": ""}

# D61: mockup.html:296-299's own two markup details, lost when this card was
# first wired up - a .gloss naming why the weakest tiers are innocuous (the
# evidence FOR the tier assignment, not decoration) and <code> around the
# machine tokens. Keyed on `derivations._DESCRIPTION_CASE_SQL`'s exact,
# fixed output strings (a closed enum from one CASE ladder), passed to
# `cards.render_card` as `raw` - never on open-ended DB text.
# D90: D61's own acceptance criterion named only the response-body row, so
# only the response-body row got a gloss - the CORS row (mockup.html:290,
# the OTHER low-tier row) kept its <code> but shipped with no gloss at all.
# Both low-tier descriptions carry one now.
_EVIDENCE_DESCRIPTION_RAW = {
    '"modelcontextprotocol" mentioned in the response body':
        '"modelcontextprotocol" mentioned in the response body '
        '<span class="gloss">— could be documentation, or a JS bundle</span>',
    'CORS headers advertise mcp-session-id, no endpoint located':
        'CORS headers advertise <code>mcp-session-id</code>, no endpoint located '
        '<span class="gloss">— advertises it would accept MCP, no endpoint found</span>',
    'Censys typed the endpoint endpoint_type=MCP':
        'Censys typed the endpoint <code>endpoint_type=MCP</code>',
}


# D50: the previous version named the probe's path-list length ("six") as
# "a fixed engineering fact about the pipeline, never a census measurement
# that could drift" - measured over the real residue cohort, only 116 of
# 135 targets actually had six distinct paths probed (14 had fewer, 5 had
# more), and diff.py's own /runs caveat already says the opposite: the
# prober's lane width CAN change between code commits. A number this layer
# can measure from `captures` is never defended as a constant; it is
# measured, every render, over whichever cohort is actually loaded.
def _residue_path_distribution_sentence(rows):
    """rows: [(paths_probed, targets), ...] from
    derivations.residue_path_count_distribution, sorted by paths_probed.
    Names the MODE (the most common paths-probed value) and, only if they
    exist, how many targets fell short of it and how many exceeded it -
    never a single literal, so a cohort where every target probed the same
    number of paths renders one clause instead of a vacuous "0 had fewer"."""
    mode_paths, mode_targets = max(rows, key=lambda r: r[1])
    fewer = [(p, n) for p, n in rows if p < mode_paths]
    more = [(p, n) for p, n in rows if p > mode_paths]
    sentence = f"{mode_targets:,} of them had exactly {mode_paths:,} distinct paths probed"
    clauses = []
    if fewer:
        clauses.append(f"{sum(n for _p, n in fewer):,} had fewer (as few as {min(p for p, _n in fewer):,})")
    if more:
        clauses.append(f"{sum(n for _p, n in more):,} had more (up to {max(p for p, _n in more):,})")
    if clauses:
        sentence += " - " + ", and ".join(clauses)
    return sentence


def _paas_zone_progression_html(rows):
    return " &rarr; ".join(f"{present:,}" for _arm, _probed, present in rows)


def _paas_zone_progression_climbs(rows):
    """True only if the MCP-present-name count is non-decreasing from the
    oldest loaded arm to the newest, AND actually rises somewhere. D48: the
    pre-existing version's `ORDER BY mcp_present ASC` made an ascending read
    unavoidable no matter what the data said - a claim that cannot be false
    is not a finding. `rows` here is ordered by each arm's own first-seen
    snapshot (derivations.paas_zone_mcp_present_by_arm), a choice made
    independently of this check, so this can and does come back False on
    real fixture data (see test_paas_zone_progression_can_fail_to_climb)."""
    names = [present for _arm, _probed, present in rows]
    return len(names) >= 2 and all(a <= b for a, b in zip(names, names[1:])) and names[0] < names[-1]


def _paas_followup_source_phrase(seen_by):
    """D59: the follow-up used to say 'sources' unconditionally, which lost
    the mockup's own 'Which registries listed the 210 open workers.dev
    servers?' whenever the actual top zone (not always workers.dev - `card`
    is data-driven) really was registry-only. Named from `seen_by` instead
    of hardcoded, so the word stays true for whichever zone actually tops
    the table: a single arm named exactly ('registry only' -> 'registries',
    matching the registry arm's own eight merged `registry:*` sources), any
    other single arm named by itself, or the generic plural for a zone seen
    by more than one arm."""
    if seen_by == "registry only":
        return "registries"
    if seen_by and seen_by.endswith(" only"):
        return f"the {seen_by[: -len(' only')]} arm"
    return "sources"


def _paas_zone_open_source_breakdown_sql(zone):
    """D106: the paas-zone card's "Which registries/sources listed the N open
    {zone} servers?" followup used to share `card.sql`
    (`derivations.paas_zone_by_watchlist`), whose only source-shaped column is
    `seen_by` - one composed arm label per zone (e.g. "registry only"), not
    the individual registries the question names. On the real census
    workers.dev's `seen_by` is 'registry only' while the registry arm alone
    fans out to six distinct `registry:*` sources.

    Scoped to the SAME population `top_open` counts (`access='OPEN'` hosts in
    this one watchlist zone, over `inventory_derived` - D76/D96), fanned out
    over each host's own `sources` list exactly like D105's per-run source
    breakdown, so re-running this SQL answers the question it's seeded onto
    instead of restating the arm-level label the card already prints."""
    lit_zone = derivations._sql_literal(zone)
    return (
        "SELECT json_extract(s.value,'$.source') AS source, "
        "count(DISTINCT i.host) AS hosts "
        "FROM inventory_derived i, json_each(i.sources) s "
        f"WHERE i.paas_zone = {lit_zone} AND i.access = 'OPEN' "
        "GROUP BY source ORDER BY hosts DESC"
    )


def _paas_zone_payload(conn):
    """RV12: `_paas_zone_card_html`'s own `cards.render_card` kwargs,
    computed once and returned as data - the card function below is now a
    thin `cards.render_card(**...)` call, and `build_payload` reads this
    same dict for the card's own `payload.Figure` (no second, independently
    computed heading/caveat). The three leading-underscore keys are extra
    scalars `build_payload` needs that are not themselves `render_card`
    kwargs."""
    card = derivations.paas_zone_by_watchlist(conn)
    watchlist_total = derivations.paas_zone_watchlist_mcp_present_total(conn)
    open_total = sum(row[3] for row in card.rows)
    probed_total = sum(row[1] for row in card.rows)
    top_zone_row = max(card.rows, key=lambda row: row[3]) if card.rows else None
    top_zone, _tp, _tm, top_open, top_seen_by = top_zone_row or (None, 0, 0, 0, None)

    progression = derivations.paas_zone_mcp_present_by_arm(conn)
    prog_rows = progression.rows
    if len(prog_rows) >= 2:
        oldest_arm, _op, oldest_n = prog_rows[0]
        newest_arm, _np, newest_n = prog_rows[-1]
        progression_html = _paas_zone_progression_html(prog_rows)
        if _paas_zone_progression_climbs(prog_rows):
            heading = (
                f"MCP-present PaaS-zone names climb {progression_html} — oldest arm "
                f"first, the {_e(oldest_arm)} arm found {oldest_n:,}, the "
                f"{_e(newest_arm)} arm found {newest_n:,}"
            )
        else:
            heading = (
                f"MCP-present PaaS-zone names run {progression_html} — oldest arm "
                f"first, the {_e(oldest_arm)} arm found {oldest_n:,}, the "
                f"{_e(newest_arm)} arm found {newest_n:,} — not a steady climb"
            )
        meaning = (
            f"The same {len(card.rows)}-zone watchlist, counted by distinct name, one "
            "arm at a time, oldest arm first by its own first-seen snapshot — never "
            "sorted by the count itself. The limit was never <code>host.</code> versus "
            "<code>web.</code> query prefixes, and it was never about the zone; it was "
            f"which seed arm looked. {_PAAS_ARM_VS_SOURCE_LABEL}"
        )
        # D95: the heading's per-arm figures (state grain, one name counted
        # once per arm that observed it) and the tfoot's whole-watchlist
        # total (inventory_derived, dedup union - one name counted once,
        # under whichever arm's observation won the "latest wins" tie-break)
        # are two different populations with the same "MCP-present names"
        # label. Nothing on the card said so. Named here from the two
        # RENDERED numbers themselves, never a hardcoded gap, so the clause
        # tracks whichever arms/zones are actually loaded.
        progression_total = sum(n for _arm, _p, n in prog_rows)
        if progression_total != watchlist_total:
            diff = progression_total - watchlist_total
            comparison = "more than" if diff > 0 else "fewer than"
            meaning += (
                f" These {len(prog_rows)} per-arm counts sum to "
                f"{progression_total:,}, {abs(diff):,} {comparison} the "
                f"{watchlist_total:,} whole-watchlist total in the table's own "
                "footer below — counted per arm, a name MCP-present in more "
                "than one arm is counted once per arm it appeared in, while "
                "the footer total dedups across arms to one winning verdict "
                "per name."
            )
    else:
        heading = (
            f"{open_total:,} MCP servers found open across the seeded PaaS zone watchlist "
            f"({probed_total:,} names probed)"
        )
        meaning = f"{_PAAS_ZONE_MEANING} {_PAAS_ARM_VS_SOURCE_LABEL}"

    followups = []
    if top_zone and top_open:
        source_phrase = _paas_followup_source_phrase(top_seen_by)
        question = f"Which {source_phrase} listed the {top_open:,} open {top_zone} servers?"
        if source_phrase in ("registries", "sources"):
            # D106: `source_phrase` names PLURAL INDIVIDUALS here (a real
            # registry, or an unnamed one of several arms) - `seen_by` on
            # `card.sql` (the default followup seed) is one composed arm
            # label, never an individual, so it cannot answer this question
            # even in principle. The single-arm case ("the web arm") names
            # one arm outright and needs no per-source fan-out.
            followups.append((question, _paas_zone_open_source_breakdown_sql(top_zone)))
        else:
            followups.append(question)
    else:
        followups.append(f"Which zones account for most of the {open_total:,} open servers seen here?")
    zero_zone = next((row[0] for row in card.rows if row[1] == 0), None)
    if zero_zone:
        followups.append(f"If {zero_zone} were seeded, how many names would we expect?")
    if top_zone and top_open:
        followups.append(f"Are the {top_zone} servers distinct deployments or one template repeated?")

    headline_query_html = (
        "<details><summary>show the headline's own query</summary><pre>"
        f"{_e(progression.sql)}</pre></details>"
    )

    # RV07: the "Seeded & probed" column name is only honest because these
    # two populations are queried, never assumed, to be the same set (see
    # _paas_zone_seed_probe_note's own docstring for what each figure is).
    seed_probe_note = _paas_zone_seed_probe_note(
        unprobed=derivations.unprobed_seed_count(conn),
        seedless=derivations.seedless_state_reconciliation(conn)["distinct_count"],
        seed_rows=derivations.seed_row_count(conn),
        distinct_targets=header_counts(conn)["probe_targets"],
    )

    return {
        "heading": heading,
        "meaning": meaning,
        "card": card,
        "headers": _PAAS_ZONE_HEADERS,
        "numeric_columns": {"probed", "mcp_present", "open_count"},
        "mono_columns": {"zone"},
        "pill": {"seen_by": _seen_by_pill_variant},
        "caveat": f"{seed_probe_note} {_paas_zone_caveat(card.rows, set(_arm_run_counts(conn)))}",
        "extra_html": headline_query_html,
        "partition": cards.PartitionSpec(
            column="mcp_present", expected_total=watchlist_total,
            label="MCP-present names, whole watchlist",
        ),
        "followups": followups,
        "anchor": "paas-zone-watchlist",
        "_open_total": open_total,
        "_probed_total": probed_total,
        "_watchlist_total": watchlist_total,
        "_zone_count": len(card.rows),
    }


def _paas_zone_card_html(conn, p=None):
    # RV30: `build_payload` already computed this dict (for the funnel's own
    # `paas_zone` Figure) - accepting it here instead of recomputing avoids
    # re-running its watchlist queries a second time on every render.
    p = _paas_zone_payload(conn) if p is None else p
    return cards.render_card(
        p["heading"], p["meaning"], p["card"],
        headers=p["headers"], numeric_columns=p["numeric_columns"], mono_columns=p["mono_columns"],
        pill=p["pill"], caveat=p["caveat"], extra_html=p["extra_html"],
        partition=p["partition"], followups=p["followups"], anchor=p["anchor"],
    )


def _paas_zone_by_source_family_label(family):
    """Human header for a source-family column - RV19 columns come straight
    from the loaded data (`derivations.paas_zone_source_families`), never a
    fixed enum, so this only prettifies the underscore in e.g. `censys_web`
    rather than mapping a closed set."""
    return family.replace("_", " ")


def _paas_zone_by_source_payload(conn):
    """RV12: same split as `_paas_zone_payload` above, for the per-source
    breakdown card."""
    families = derivations.paas_zone_source_families(conn)
    card = derivations.paas_zone_by_source_family(conn, families=families)
    overlap = derivations.paas_zone_source_family_overlap_count(conn)

    heading = (
        f"{overlap:,} PaaS-watchlist host{'s' if overlap != 1 else ''} "
        f"{'are' if overlap != 1 else 'is'} vouched for by more than one source"
    )
    meaning = (
        "Per-source counts overlap by construction: a host listed by two sources is "
        f"counted under both, so the {len(families)} source column"
        f"{'s' if len(families) != 1 else ''} here never sum to a whole. "
        f"{_PAAS_SOURCE_VS_ARM_LABEL}"
    )
    caveat = (
        f"These columns overlap - {overlap:,} host{'s' if overlap != 1 else ''} in this "
        "watchlist carry more than one source family - so no column total and no "
        "percentage across them is meaningful; read each column as its own count, "
        "never as a share of a whole."
    )
    headers = ["Zone"] + [_paas_zone_by_source_family_label(f) for f in families]
    numeric_columns = set(card.columns) - {"zone"}
    return {
        "heading": heading,
        "meaning": meaning,
        "card": card,
        "headers": headers,
        "numeric_columns": numeric_columns,
        "mono_columns": {"zone"},
        "caveat": caveat,
        "anchor": "paas-zone-by-source",
        "_overlap": overlap,
        "_family_count": len(families),
    }


def _paas_zone_by_source_card_html(conn, p=None):
    # RV30: same reuse as `_paas_zone_card_html` above - `build_payload`
    # already paid for this dict's watchlist/source-family queries.
    p = _paas_zone_by_source_payload(conn) if p is None else p
    return cards.render_card(
        p["heading"], p["meaning"], p["card"],
        headers=p["headers"], numeric_columns=p["numeric_columns"], mono_columns=p["mono_columns"],
        caveat=p["caveat"], anchor=p["anchor"],
    )


def _evidence_tier_card_html(conn):
    card = derivations.evidence_tier_by_target(conn)
    # D55: `total` used to be `sum(row[-1] for row in card.rows)` - the same
    # rows the partition check below re-sums, so the two sides moved
    # together and the check could never fail for any data. Queried
    # independently now, so a future dropped bucket (D26's own published
    # defect) makes the partition raise instead of comparing a query
    # against itself.
    total = derivations.evidence_tier_target_total(conn)
    high_targets = sum(row[-1] for row in card.rows if row[-2] == "high")
    per_source_total = derivations.evidence_tier_per_source_total(conn)

    followups = [f"How come {total:,} NOT_MCP_UNVERIFIED appear in the seed in the first place?"]
    caveat = None
    total_query_html = (
        "<details><summary>show the total's own query</summary><pre>"
        f"{_e(derivations.EVIDENCE_TIER_TARGET_TOTAL_SQL)}</pre></details>"
    )
    path_distribution_query_html = ""
    if high_targets:
        distribution_card = derivations.residue_path_count_distribution(conn)
        path_distribution = distribution_card.rows
        _assert_sum("residue path distribution", sum(n for _p, n in path_distribution), high_targets)
        path_distribution_query_html = (
            "<details><summary>show the path-distribution query</summary><pre>"
            f"{_e(distribution_card.sql)}</pre></details>"
        )
        caveat = (
            f"<b>The residue is the finding.</b> {high_targets:,} targets carry the "
            f"strongest possible seed evidence and all {high_targets:,} answered "
            f"HTTP — alive, located by a scanner. "
            f"{_residue_path_distribution_sentence(path_distribution)}, nothing found. "
            "The seed carries this evidence in "
            "<code>meta.censys_mcp_endpoint</code>, so the next question is whether "
            "the path the source knew was among the paths we tried on each one."
        )
        # D100: this used to be a plain string, defaulting to `card.sql`
        # (evidence_tier_by_target - description/tier/targets, no path
        # column at all) even though the card already computes the
        # path-distribution query the question actually needs, two lines
        # above. Given as a `(question, sql)` pair so re-running the seeded
        # SQL can answer it.
        followups.append(
            (
                f"For the {high_targets:,} high-evidence misses, was the endpoint path "
                "among the paths we probed?",
                distribution_card.sql,
            )
        )

    # D102: the excess (per-source total minus per-target total) is the count of
    # EXTRA SOURCE MEMBERSHIPS - every source beyond the first on a target that
    # carries more than one - not the count of multi-source targets themselves
    # (888 on the real census, against a 1,911 excess run to 69 sources on one
    # target). Naming the excess "the multi-source targets" implied the two were
    # the same population; they never were.
    excess = per_source_total - total
    details_note = (
        f"Counting per <em>source</em> instead of per target gives {per_source_total:,} "
        f"against {total:,} rows — {excess:,} more, exactly the extra source "
        "memberships those multi-source targets carry beyond their first. "
        "That was a published defect."
    )

    return cards.render_card(
        f"{total:,} targets answered HTTP but showed no MCP — because a scanner saw a marker, not a server",
        _EVIDENCE_MEANING,
        card,
        headers=_EVIDENCE_HEADERS,
        numeric_columns={"targets"},
        pill={"tier": _EVIDENCE_TIER_PILL},
        raw={"description": _EVIDENCE_DESCRIPTION_RAW},
        partition=cards.PartitionSpec(column="targets", expected_total=total, label="Highest tier per target"),
        caveat=caveat,
        details_note=details_note,
        extra_html=total_query_html + path_distribution_query_html,
        followups=followups,
        anchor="evidence-tiers",
    )


def _findings_section_html(conn, paas_zone=None, paas_zone_by_source=None):
    """The mockup's 'What this census found' section (mockup.html:244) -
    wired here because D21 is the first story to route any hand-built card
    through cards.py; the derivations themselves (D06) already returned
    these exact rows on live data, they were simply never rendered.

    RV30: `paas_zone`/`paas_zone_by_source` are `build_payload`'s already-
    computed dicts, threaded through so the two PaaS-zone cards below stop
    re-running their own watchlist queries a second time per render - on
    the real census this pair was measured as 4.8s of an 8.4s render."""
    return cards.render_section(
        "funnel-findings",
        "What this census found",
        "ranked, most consequential first",
        [
            _paas_zone_card_html(conn, paas_zone),
            _paas_zone_by_source_card_html(conn, paas_zone_by_source),
            _evidence_tier_card_html(conn),
        ],
    )
