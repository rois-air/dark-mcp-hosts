"""D08: the funnel screen - seed -> mcp_confidence -> access -> live/dark ->
takeoverable, over the deduplicated union (mockup.html #funnel).

Absolute counts only. DASHBOARD.md's founding rule for this screen: these
runs are near-disjoint populations selected by different rules, not repeated
measurements of one population, so a pooled percentage (e.g. "MCP_OPEN is
32% of the host arm and 43% of the registry arm") is a weighted average of
the selection rules that moves when the next arm freezes. Nothing rendered
here is a rate; every number is a count, and a test scans this module's own
stages for a literal '%' to enforce it (the takeoverable rung is D14's own
output and carries its own already-verified coverage percentage, which is
a single coverage statistic, never a pooled rate).

mcp_confidence and access are two independent axes (see derive.py) - access
is rendered as its own stage, explicitly labelled "a separate axis, not a
rung", never nested under a confidence band.

Every stage that claims to partition a total is checked against a caller-
supplied `expected_*` value and raises `FunnelPartitionError`, naming the
stage, if the bands don't sum to it - mirroring cards.PartitionSpec's
raise-instead-of-render-wrong convention (D10). The composition strip is
deliberately NOT checked this way: it is the RAW per-run seed count ("every
target any run reached"), and runs overlap by only ~3% of the deduplicated
union, so it is never claimed to sum to the union total.

The takeoverable rung is read from D14 (watch_reader) and computes no
verdict of its own; a watch directory with no runs yet renders that absence
honestly rather than as a measured zero.

stdlib only: html. No file I/O beyond the connection given, no network.
"""
import html as html_lib

from . import cards, derivations, watch_reader

_CONFIDENCE_ORDER = ("CONFIRMED", "PROBABLE", "INDICATED", "NONE")
_ACCESS_ORDER = ("AUTH_GATED", "OPEN", "UNREACHED", "DISABLED")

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


def _assert_sum(stage_name, actual, expected):
    if actual != expected:
        raise FunnelPartitionError(
            f"funnel stage {stage_name!r} bands sum to {actual}, expected {expected}"
        )


HEADER_SQL = (
    f"SELECT (SELECT count(*) FROM ({HOST_GRAIN_UNION_SQL})), (SELECT count(*) FROM inventory)"
)


def header_counts(conn):
    """(hostnames, probe_targets) over the whole deduplicated union - the
    two grains the header must always print together. hostnames is the
    host-grain row count (one row per host/IP); probe_targets is the
    port-grain row count."""
    hostnames, probe_targets = conn.execute(HEADER_SQL).fetchone()
    return {"hostnames": hostnames, "probe_targets": probe_targets}


COMPOSITION_SQL = (
    "SELECT snapshot, arm, count(*) FROM seed GROUP BY snapshot, arm ORDER BY snapshot"
)


def composition(conn):
    """Per-run raw seed counts - 'every target any run reached'. NOT deduped
    and NOT asserted to sum to the union total: these are near-disjoint
    populations (DASHBOARD.md measures 3.3% overlap on the real census), so
    the raw per-run contributions legitimately sum to more than the union."""
    rows = conn.execute(COMPOSITION_SQL).fetchall()
    return [{"snapshot": r[0], "arm": r[1], "targets": r[2]} for r in rows]


CONFIDENCE_HOSTNAMES_SQL = (
    f"SELECT mcp_confidence, count(*) FROM ({HOST_GRAIN_UNION_SQL}) GROUP BY mcp_confidence"
)
CONFIDENCE_TARGETS_SQL = (
    "SELECT mcp_confidence, count(*) FROM inventory_derived GROUP BY mcp_confidence"
)


def confidence_bands(conn, expected_hostnames, expected_targets):
    """{band: {hostnames, probe_targets}} for every mcp_confidence value,
    checked to partition exactly the caller-supplied totals - the caller
    (render_body) passes header_counts' own numbers, so this always
    partitions the same denominator the header just printed. hostnames is
    counted at the host grain (HOST_GRAIN_UNION_SQL) so a multi-port host
    whose ports land in different bands is never double-counted."""
    host_rows = dict(conn.execute(CONFIDENCE_HOSTNAMES_SQL).fetchall())
    target_rows = dict(conn.execute(CONFIDENCE_TARGETS_SQL).fetchall())
    bands = {
        band: {"hostnames": host_rows.get(band, 0), "probe_targets": target_rows.get(band, 0)}
        for band in set(host_rows) | set(target_rows)
    }
    _assert_sum(
        "mcp_confidence (hostnames)",
        sum(b["hostnames"] for b in bands.values()),
        expected_hostnames,
    )
    _assert_sum(
        "mcp_confidence (probe_targets)",
        sum(b["probe_targets"] for b in bands.values()),
        expected_targets,
    )
    return bands


ACCESS_HOSTNAMES_SQL = (
    f"SELECT access, count(*) FROM ({HOST_GRAIN_UNION_SQL}) "
    "WHERE access IS NOT NULL GROUP BY access"
)
ACCESS_TARGETS_SQL = (
    "SELECT access, count(*) FROM inventory_derived WHERE access IS NOT NULL GROUP BY access"
)

MCP_POSITIVE_HOSTNAMES_SQL = (
    f"SELECT count(*) FROM ({HOST_GRAIN_UNION_SQL}) WHERE mcp_confidence != 'NONE'"
)
MCP_POSITIVE_TARGETS_SQL = (
    "SELECT count(*) FROM inventory_derived WHERE mcp_confidence != 'NONE'"
)


def access_bands(conn, expected_hostnames, expected_targets):
    """{band: {hostnames, probe_targets}} for every access value - a
    separate axis over the MCP-positive subset only, checked to partition
    the caller-supplied MCP-positive hostname/target counts (access is
    NULL, by construction, for confidence=NONE rows)."""
    host_rows = dict(conn.execute(ACCESS_HOSTNAMES_SQL).fetchall())
    target_rows = dict(conn.execute(ACCESS_TARGETS_SQL).fetchall())
    bands = {
        band: {"hostnames": host_rows.get(band, 0), "probe_targets": target_rows.get(band, 0)}
        for band in set(host_rows) | set(target_rows)
    }
    _assert_sum(
        "access (hostnames)",
        sum(b["hostnames"] for b in bands.values()),
        expected_hostnames,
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


# --- rendering ---------------------------------------------------------------

_TOP_CAVEAT = (
    "<b>Read as counts, never as rates.</b> These runs are near-disjoint "
    "populations selected by different rules, not repeated measurements of "
    "one population - a pooled percentage would be a weighted average of "
    "the selection rules that moves every time the next arm freezes. And a "
    "probe target is not a server: some arms are IP-keyed while others are "
    "hostname-keyed, so one physical machine can be counted under two "
    "target ids."
)

_CONFIDENCE_GLOSS = (
    'Partitions exactly: {hostnames} hostnames, {targets} probe targets. '
    '<b>Confirmed</b> means protocol-level proof - a handshake, or an RFC '
    '9728 challenge on a located endpoint. It does <em>not</em> mean '
    'reachable; that is the next axis.'
)

_DARK_WIDE_GLOSS = (
    'Dark = the name itself is gone. The <b>wider</b> definition additionally '
    'counts <code>DEAD_A_RECORD</code> and reads <b>{wide_hostnames} hostnames '
    '/ {wide_targets} probe targets</b>, but those are services merely down on '
    'domains still registered. Both are shown because one word carrying two '
    'meanings is how a large gap between them travels unnoticed.'
)

_DARK_FIELD_DISAGREEMENT = (
    '<b>Two fields disagree on which names are dark, and this rung reports '
    'that rather than pick a winner.</b> <code>resolution_status</code> '
    'marks <b>{status_hostnames} hostnames</b> dark - kept as this rung\'s '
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
    'does not adjudicate which upstream field is right.'
)

_TARGETS_GLOSS = (
    "A probe-target count is not a count of distinct servers: IP-keyed arms "
    "and hostname-keyed arms use different grains, so one physical machine "
    "can appear under two target ids."
)


def _band_html(label, band):
    hostnames = band["hostnames"]
    targets = band["probe_targets"]
    return (
        '<div class="band"><div class="k">{label}</div>'
        '<div class="v">{h} hostnames <small>/ {t} probe targets</small></div></div>'
    ).format(label=_e(label), h=hostnames, t=targets)


def _composition_html(rows):
    if not rows:
        return ""
    legend = "".join(
        f'<span>{_e(r["snapshot"])} ({_e(r["arm"])}) - {r["targets"]}</span>'
        for r in rows
    )
    return f'<div class="legend">{legend}</div>'


def _stage_html(title, subtitle, val_html):
    return (
        '<div class="stage"><div class="lab"><div class="t">{title}</div>'
        '<div class="s">{subtitle}</div></div><div class="val">{val}</div></div>'
    ).format(title=_e(title), subtitle=_e(subtitle), val=val_html)


def _takeoverable_stage_html(conn, watch_dir, provenance):
    if not watch_dir:
        return (
            '<div class="stage"><div class="lab"><div class="t">Takeoverable</div>'
            '<div class="s">read from the watcher</div></div><div class="val">'
            '<div class="caveat">No watch directory configured - the peer '
            "watcher (watch.py) has not been wired up to this deployment yet."
            "</div></div></div>"
        )
    try:
        run = watch_reader.load_run(watch_dir)
    except FileNotFoundError:
        return (
            '<div class="stage"><div class="lab"><div class="t">Takeoverable</div>'
            '<div class="s">read from the watcher</div></div><div class="val">'
            f'<div class="caveat">No watch/&lt;date&gt;.json run found under '
            f'{_e(watch_dir)} - the peer watcher has not produced one yet.'
            "</div></div></div>"
        )
    total_names = header_counts(conn)["hostnames"]
    return watch_reader.render_takeoverable_stage(run, total_names, provenance=provenance)


def render_body(conn, watch_dir=None, provenance=None):
    """The full `<section id="funnel">` body: stages seed -> mcp_confidence
    -> access -> live/dark -> takeoverable, each stage's own query attached
    beside it in a collapsed `<details>`."""
    header = header_counts(conn)
    hostnames, probe_targets = header["hostnames"], header["probe_targets"]

    conf_bands = confidence_bands(conn, hostnames, probe_targets)
    mcp_positive_hostnames = conn.execute(MCP_POSITIVE_HOSTNAMES_SQL).fetchone()[0]
    mcp_positive_targets = conn.execute(MCP_POSITIVE_TARGETS_SQL).fetchone()[0]
    acc_bands = access_bands(conn, mcp_positive_hostnames, mcp_positive_targets)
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

    seed_val = (
        f'<div class="big">{hostnames} hostnames <small>&middot; {probe_targets} '
        f'probe targets</small></div>'
        f'{_composition_html(composition(conn))}'
        f'<p class="gloss">{_TARGETS_GLOSS}</p>'
    )

    conf_val = (
        '<div class="bands">'
        + "".join(_band_html(band, conf_bands[band]) for band in _CONFIDENCE_ORDER if band in conf_bands)
        + "</div>"
        + f'<p class="gloss">{_CONFIDENCE_GLOSS.format(hostnames=hostnames, targets=probe_targets)}</p>'
    )

    access_val = (
        '<div class="bands">'
        + "".join(_band_html(band, acc_bands[band]) for band in _ACCESS_ORDER if band in acc_bands)
        + "</div>"
    )

    dark_val = (
        f'<div class="big">{narrow["hostnames"]} hostnames dark <small>&middot; '
        f'{narrow["probe_targets"]} probe targets</small></div>'
        f'<p class="gloss">{_DARK_WIDE_GLOSS.format(wide_hostnames=wide["hostnames"], wide_targets=wide["probe_targets"])}</p>'
        f'<div class="caveat">{_DARK_FIELD_DISAGREEMENT.format(status_hostnames=disagreement_status["hostnames"], field_hostnames=disagreement_field["hostnames"], disagree_hostnames=disagreement_gap["hostnames"], impossible_hostnames=disagreement_impossible["hostnames"])}</div>'
    )

    query_details = (
        "<details><summary>show the query</summary><pre>"
        f"{_e(HEADER_SQL)};\n{_e(CONFIDENCE_HOSTNAMES_SQL)};\n"
        f"{_e(CONFIDENCE_TARGETS_SQL)};\n{_e(ACCESS_HOSTNAMES_SQL)};\n{_e(ACCESS_TARGETS_SQL)};\n"
        f"{_e(dark_card.sql)};\n{_e(disagreement_card.sql)}"
        "</pre></details>"
    )

    body = cards.render_raw_card(
        f'<div class="caveat">{_TOP_CAVEAT}</div>'
        + _stage_html("Seeded & probed", "every target any run reached", seed_val)
        + _stage_html("MCP confidence", "what our own probe concluded", conf_val)
        + _stage_html("Access", "a separate axis, not a rung", access_val)
        + _stage_html("Live / dark", "narrow definition", dark_val)
        + _takeoverable_stage_html(conn, watch_dir, provenance)
        + query_details
    )

    funnel_section = (
        '<section id="funnel"><h2>The funnel '
        '<span class="n">deduplicated union &middot; latest observation wins &middot; counts only</span></h2>'
        + body
        + "</section>"
    )
    return funnel_section + _findings_section_html(conn)


_PAAS_ZONE_MEANING = (
    "Open MCP servers concentrate in the PaaS zones this census watches for - a zero "
    "row means this census never looked there, never that the zone is empty."
)
_PAAS_ZONE_CAVEAT = (
    "<b>A zero here means this census never looked</b>, not that the zone is empty. "
    "Zones are always rendered even at zero, because a zone missing from a table reads "
    "as \"checked, clean\"."
)
_PAAS_ZONE_HEADERS = ["Zone", "Probed", "MCP present", "Open", "Seen by"]

_EVIDENCE_MEANING = (
    "These are not failures - a seed source flagged a marker that describes a mention "
    "of MCP, not a running endpoint."
)
_EVIDENCE_HEADERS = ["What the source actually saw", "Tier", "Targets"]


def _paas_zone_card_html(conn):
    card = derivations.paas_zone_by_watchlist(conn)
    by_zone = {row[0]: row for row in card.rows}
    open_total = sum(row[3] for row in card.rows)
    probed_total = sum(row[1] for row in card.rows)

    followups = []
    workers_dev = by_zone.get("workers.dev")
    if workers_dev and workers_dev[3] > 0:
        followups.append(f"Which registries listed the {workers_dev[3]:,} open workers.dev servers?")
    else:
        followups.append(f"Which zones account for most of the {open_total:,} open servers seen here?")

    return cards.render_card(
        f"{open_total:,} MCP servers found open across the seeded PaaS zone watchlist "
        f"({probed_total:,} probed)",
        _PAAS_ZONE_MEANING,
        card,
        headers=_PAAS_ZONE_HEADERS,
        numeric_columns={"probed", "mcp_present", "open_count"},
        caveat=_PAAS_ZONE_CAVEAT,
        followups=followups,
        anchor="paas-zone-watchlist",
    )


def _evidence_tier_card_html(conn):
    card = derivations.evidence_tier_by_target(conn)
    total = sum(row[-1] for row in card.rows)
    high_targets = sum(row[-1] for row in card.rows if row[-2] == "high")

    followups = [f"How come {total:,} NOT_MCP_UNVERIFIED appear in the seed in the first place?"]
    caveat = None
    if high_targets:
        caveat = (
            f"<b>The residue is the finding.</b> {high_targets:,} targets carry the "
            "strongest possible seed evidence and still show no MCP - alive, located "
            "by a scanner, nothing found."
        )
        followups.append(
            f"For the {high_targets:,} high-evidence misses, was the endpoint path "
            "among the paths we probed?"
        )

    return cards.render_card(
        f"{total:,} targets answered HTTP but showed no MCP",
        _EVIDENCE_MEANING,
        card,
        headers=_EVIDENCE_HEADERS,
        numeric_columns={"targets"},
        partition=cards.PartitionSpec(column="targets", expected_total=total, label="Highest tier per target"),
        caveat=caveat,
        followups=followups,
        anchor="evidence-tiers",
    )


def _findings_section_html(conn):
    """The mockup's 'What this census found' section (mockup.html:244) -
    wired here because D21 is the first story to route any hand-built card
    through cards.py; the derivations themselves (D06) already returned
    these exact rows on live data, they were simply never rendered."""
    return cards.render_section(
        "funnel-findings",
        "What this census found",
        "ranked, most consequential first",
        [_paas_zone_card_html(conn), _evidence_tier_card_html(conn)],
    )
