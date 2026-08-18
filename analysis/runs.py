"""D11: the Runs screen (mockup.html #runs, first card - the overlap matrix,
plus the per-run funnels the story requires but the mockup doesn't draw) and
the single-run drilldown route (mockup.html #drill header + state table).

The founding fact this screen exists to state plainly: the runs are
near-disjoint POPULATIONS, not repeated measurements of one population
(DASHBOARD.md). Only ~3.3% of the deduplicated union's targets are seen in
more than one run, and two snapshots sharing an arm label (e.g. the two
`censys_web` runs) can still be an incomparable sample - the delta arm is
selected to be precisely the names the other one did NOT have. So: an
overlap matrix, per-run funnels rendered SIDE BY SIDE, and never a combined
trend line across them.

Per-run funnels are computed from each snapshot's own raw `state` rows
(never `inventory_derived`, which is the cross-run DEDUPLICATED union D08
already renders) - a single run's own mcp_confidence/access split, exactly
as that run saw it, nothing merged in from any other run.

The overlap headline (targets seen in >1 run / distinct targets total) is
the one place a percentage over the union is allowed: DASHBOARD.md is
explicit this is "a property of the union, not a measurement rate", unlike
every other cross-arm percentage funnel.py refuses to render.

On the single-run drilldown, percentages ARE shown throughout - the
denominator is one run and means something. A collapsed "N further states"
row keeps the mcp_state partition complete rather than truncating it.

stdlib only: html + sqlite3 (via the connection given). No file I/O, no
network - `code_commit` and `source_counts` come from the `provenance` table
D01's loader already populates from MANIFEST.json, never a fresh file read.
"""
import html as html_lib

from . import derive, diff, retractions

_CONFIDENCE_ORDER = ("CONFIRMED", "PROBABLE", "INDICATED", "NONE")
_ACCESS_ORDER = ("AUTH_GATED", "OPEN", "UNREACHED", "DISABLED")

_STATE_GLOSS = {
    "MCP_OPEN": "handshake completed - callable with no auth",
    "MCP_OPEN_UNCONFIRMED": "mcp-session-id on a 2xx, no handshake",
    "MCP_AUTH_PROTECTED": "confirmed MCP, behind auth",
    "MCP_PRESENT_DISABLED": "MCP present but disabled by the operator",
    "MCP_ENDPOINT_PROBE_FAILED": "endpoint located, probe could not complete",
    "MCP_PRESENT_UNREACHED": "seed evidence of MCP, probe never reached it",
    "NOT_MCP_UNVERIFIED": "answered, no MCP evidence",
    "INDETERMINATE_REDIRECT": "redirected off-scope, could not follow",
    "INDETERMINATE_WAF": "blocked by a WAF/bot check",
    "INDETERMINATE_TLS": "TLS handshake failed",
    "UNREACHABLE": "no connection at any layer",
}

DRILL_TOP_N = 4


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


# --- data ---------------------------------------------------------------------

RUN_LIST_SQL = "SELECT snapshot, arm, count(*) FROM seed GROUP BY snapshot, arm ORDER BY snapshot"
CODE_COMMIT_SQL = "SELECT snapshot, value FROM provenance WHERE kind='manifest' AND key='code_commit'"
SOURCE_COUNT_SQL = "SELECT snapshot, key, value FROM provenance WHERE kind='source_count'"


def list_runs(conn):
    """One row per loaded (snapshot, arm): its raw seed target count,
    code_commit (None if the manifest never carried one), and per-source
    counts from the manifest (absence -> an empty dict, never an error)."""
    commits = dict(conn.execute(CODE_COMMIT_SQL).fetchall())
    source_counts = {}
    for snapshot, key, value in conn.execute(SOURCE_COUNT_SQL).fetchall():
        source_counts.setdefault(snapshot, {})[key] = int(value)
    return [
        {
            "snapshot": snapshot, "arm": arm, "targets": targets,
            "code_commit": commits.get(snapshot),
            "source_counts": source_counts.get(snapshot, {}),
        }
        for snapshot, arm, targets in conn.execute(RUN_LIST_SQL).fetchall()
    ]


# target_id is `authority:port` and is the seed table's primary key together
# with snapshot, so within one snapshot it is unique - a self-join on it
# therefore matches each row with itself exactly once on the diagonal
# (a.snapshot == b.snapshot), and counts a true set intersection off it.
OVERLAP_SQL = (
    "SELECT a.snapshot, b.snapshot, count(*) FROM seed a JOIN seed b "
    "ON a.target_id = b.target_id WHERE a.snapshot <= b.snapshot "
    "GROUP BY a.snapshot, b.snapshot"
)


def overlap_matrix(conn):
    """(snapshots, {snapshot: {snapshot: shared_target_count}}) - symmetric;
    the diagonal is that run's own raw target count, the off-diagonal is the
    count of target_id strings shared by both runs' seed tables."""
    snapshots = sorted(r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM seed"))
    matrix = {a: {b: 0 for b in snapshots} for a in snapshots}
    for a, b, n in conn.execute(OVERLAP_SQL).fetchall():
        matrix[a][b] = n
        matrix[b][a] = n
    return snapshots, matrix


MULTI_RUN_TARGETS_SQL = (
    "SELECT count(*) FROM (SELECT target_id FROM seed GROUP BY target_id "
    "HAVING count(DISTINCT snapshot) > 1)"
)
DISTINCT_TARGETS_SQL = "SELECT count(DISTINCT target_id) FROM seed"


def multi_run_share(conn):
    """(targets seen in more than one run, distinct targets total). The one
    percentage this screen is allowed to print over the whole union -
    DASHBOARD.md: 'a property of the union, not a measurement rate'."""
    multi = conn.execute(MULTI_RUN_TARGETS_SQL).fetchone()[0]
    total = conn.execute(DISTINCT_TARGETS_SQL).fetchone()[0]
    return multi, total


STATE_COUNTS_SQL = "SELECT mcp_state, count(*) FROM state WHERE snapshot=? GROUP BY mcp_state"


def per_run_bands(conn, snapshot):
    """(confidence_bands, access_bands, total) computed from this ONE run's
    own raw `state` rows - never inventory_derived, which pools every loaded
    run into one deduplicated union."""
    rows = conn.execute(STATE_COUNTS_SQL, (snapshot,)).fetchall()
    total = sum(n for _, n in rows)
    confidence, access = {}, {}
    for state, n in rows:
        c = derive.mcp_confidence(state)
        confidence[c] = confidence.get(c, 0) + n
        a = derive.access(state)
        if a:
            access[a] = access.get(a, 0) + n
    return confidence, access, total


def state_distribution(conn, snapshot, top_n=DRILL_TOP_N):
    """(top rows [(state, count), ...] ordered by count desc, rest_count,
    rest_state_count, total) for one run - the mockup's #drill state table:
    the `top_n` largest states shown individually, everything else collapsed
    into one 'N further states' row so the partition stays complete."""
    rows = conn.execute(
        "SELECT mcp_state, count(*) AS n FROM state WHERE snapshot=? "
        "GROUP BY mcp_state ORDER BY n DESC, mcp_state",
        (snapshot,),
    ).fetchall()
    total = sum(n for _, n in rows)
    top, rest = rows[:top_n], rows[top_n:]
    rest_count = sum(n for _, n in rest)
    return top, rest_count, len(rest), total


# --- rendering: runs screen ----------------------------------------------------

_ARM_CAVEAT = (
    "No trend line is drawn across these, and none should be. Two snapshots "
    "sharing an <em>arm label</em> can still be incomparable samples: two "
    "<code>censys_web</code> runs can be selected to exclude each other's "
    "names entirely, by construction."
)


def _overlap_card_html(conn):
    snapshots, matrix = overlap_matrix(conn)
    multi, total = multi_run_share(conn)
    pct = round(100 * multi / total, 1) if total else 0

    if not snapshots:
        return (
            '<div class="card"><h3>0 runs loaded</h3>'
            '<p class="means">No snapshot is loaded yet - nothing to compare.</p></div>'
        )

    header_cells = "".join(f"<th>{_e(s)}</th>" for s in snapshots)
    body_rows = []
    for a in snapshots:
        cells = "".join(
            f'<td class="n{" d" if a == b else ""}">{matrix[a][b]}</td>' for b in snapshots
        )
        body_rows.append(f"<tr><th>{_e(a)}</th>{cells}</tr>")

    return (
        '<div class="card">'
        f"<h3>Only {multi} of {total} targets ({pct}%) appear in more than one run</h3>"
        '<p class="means">Two snapshots overlapping heavily would mean one is '
        "mostly re-measuring the other; these mostly don't, because each run's "
        "seed rule selects a different slice of the internet.</p>"
        f'<table class="mx"><thead><tr><th></th>{header_cells}</tr></thead>'
        f"<tbody>{''.join(body_rows)}</tbody></table>"
        f'<div class="caveat">{_ARM_CAVEAT}</div>'
        "<details><summary>show the query</summary><pre>"
        f"{_e(OVERLAP_SQL)}</pre></details>"
        "</div>"
    )


def _mini_bands_html(bands, order):
    return "".join(
        f'<div class="band"><div class="k">{_e(band)}</div><div class="v">{bands[band]}</div></div>'
        for band in order
        if band in bands
    )


def _per_run_funnel_html(conn, run):
    snapshot = run["snapshot"]
    confidence, access, total = per_run_bands(conn, snapshot)
    if run["source_counts"]:
        sources = " &middot; ".join(
            f"{_e(k)}: {v}" for k, v in sorted(run["source_counts"].items())
        )
    else:
        sources = "no per-source breakdown recorded on this manifest"
    return (
        '<div class="run-funnel">'
        f'<h4>{_e(snapshot)} <span class="n">{_e(run["arm"])} &middot; {total} targets</span></h4>'
        f'<p class="gloss">{sources}</p>'
        f'<div class="bands">{_mini_bands_html(confidence, _CONFIDENCE_ORDER)}</div>'
        f'<div class="bands">{_mini_bands_html(access, _ACCESS_ORDER)}</div>'
        "</div>"
    )


def _funnels_card_html(conn):
    runs = list_runs(conn)
    if not runs:
        return ""
    heading = (
        f"{len(runs)} runs, funneled separately - never summed into one trend"
        if len(runs) != 1 else "1 run loaded, funneled on its own"
    )
    funnels = "".join(_per_run_funnel_html(conn, r) for r in runs)
    return (
        '<div class="card">'
        f"<h3>{heading}</h3>"
        '<p class="means">Each run\'s own mcp_confidence/access split, computed '
        "from that run's raw probe results alone - never merged with any other "
        "run, and never added together into a combined number.</p>"
        f'<div class="run-funnels">{funnels}</div>'
        "</div>"
    )


def render_runs_body(conn, watch_dir=None):
    """The full `<section id="runs">` body: the overlap matrix card (mockup's
    first #runs card), D12's comparability-gated diff card(s) (mockup's
    second #runs card), D13's retracted-verdict card(s) (mockup's third
    #runs card, read from watch/<date>.json - never the `state` table), and
    the per-run funnels card the story requires."""
    body = (
        _overlap_card_html(conn) + diff.render_diff_cards_html(conn)
        + retractions.render_retracted_cards_html(watch_dir) + _funnels_card_html(conn)
    )
    return (
        '<section id="runs"><h2>How the runs relate '
        '<span class="n">arms are not versions</span></h2>' + body + "</section>"
    )


# --- rendering: single-run drilldown -------------------------------------------

def _drill_state_table_html(conn, snapshot):
    top, rest_count, rest_states, total = state_distribution(conn, snapshot)
    rows_html = []
    for state, n in top:
        pct = round(100 * n / total, 1) if total else 0
        gloss = _STATE_GLOSS.get(state, "")
        rows_html.append(
            f'<tr><td><code>{_e(state)}</code></td><td class="n">{n}</td>'
            f'<td class="n">{pct}%</td><td class="gloss">{_e(gloss)}</td></tr>'
        )
    if rest_states:
        rest_pct = round(100 * rest_count / total, 1) if total else 0
        rows_html.append(
            f'<tr><td class="gloss">{rest_states} further states</td>'
            f'<td class="n">{rest_count}</td><td class="n">{rest_pct}%</td>'
            '<td class="gloss">expand for the full partition</td></tr>'
        )
    return (
        "<table><thead><tr><th>State</th><th class=\"n\">Targets</th>"
        '<th class="n">% of run</th><th>Meaning</th></tr></thead>'
        f"<tbody>{''.join(rows_html)}</tbody>"
        f'<tfoot><tr><td>Total</td><td class="n">{total}</td><td class="n">100%</td><td></td></tr></tfoot>'
        "</table>"
    )


def render_drilldown_body(conn, snapshot, extra_html=""):
    """The `<section id="drill">` header + state table for one run
    (mockup.html #drill). `extra_html` is appended inside the section before
    the closing tag - the run picker and the chat form (D15/D16's) are
    rendered by server.py and passed in here rather than this module
    reaching for them itself."""
    runs = {r["snapshot"]: r for r in list_runs(conn)}
    run = runs.get(snapshot)
    if run is None:
        return (
            '<section id="drill"><h2>No run selected</h2>'
            f"<p>Pick a run below to drill into.</p>{extra_html}</section>"
        )
    commit = run["code_commit"] or "ABSENT"
    subtitle = f'arm: {run["arm"]} &middot; {run["targets"]} targets &middot; code_commit {_e(commit)}'
    table = _drill_state_table_html(conn, snapshot)
    return (
        f'<section id="drill"><h2>{_e(snapshot)} <span class="n">{subtitle}</span></h2>'
        '<div class="card">'
        f"<h3>The state partition for {_e(snapshot)}</h3>"
        '<p class="means">Percentages are shown here because this is a single '
        "run, where the denominator means something.</p>"
        f"{table}"
        f"</div>{extra_html}</section>"
    )


def render_run_picker_html(conn, selected=None):
    runs = list_runs(conn)
    options = "".join(
        f'<option value="{_e(r["snapshot"])}"{" selected" if r["snapshot"] == selected else ""}>'
        f'{_e(r["snapshot"])}</option>'
        for r in runs
    )
    return (
        '<form class="run-picker" method="get" action="/drill">'
        f'<label>Run<select name="snapshot">{options}</select></label>'
        "<button type=\"submit\">Drill in</button></form>"
    )


def latest_snapshot(conn):
    rows = [r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM seed ORDER BY snapshot")]
    return rows[-1] if rows else None
