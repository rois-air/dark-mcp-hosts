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

from . import cards, derivations, derive, diff, funnel, load, retractions

_CONFIDENCE_ORDER = ("CONFIRMED", "PROBABLE", "INDICATED", "NONE")
_ACCESS_ORDER = ("AUTH_GATED", "OPEN", "UNREACHED", "DISABLED")

DRILL_TOP_N = 4

# D36: a full 40-char commit is unreadable next to the mockup's 7-char form
# (its own drill header prints `code_commit c683ac8`) - `git`'s own default
# abbreviation length, and unambiguous at this repo's commit count.
_SHORT_COMMIT_LEN = 7


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _n(value):
    """Thousands-separated for a plain int/float count; escaped as-is
    otherwise - see funnel._n."""
    return f"{value:,}" if isinstance(value, (int, float)) and not isinstance(value, bool) else _e(value)


def _short_commit(commit):
    return commit[:_SHORT_COMMIT_LEN] if commit else "ABSENT"


# --- data ---------------------------------------------------------------------

RUN_LIST_SQL = "SELECT snapshot, arm, count(*) FROM state GROUP BY snapshot, arm ORDER BY snapshot"
CODE_COMMIT_SQL = "SELECT snapshot, value FROM provenance WHERE kind='manifest' AND key='code_commit'"
SOURCE_COUNT_SQL = "SELECT snapshot, key, value FROM provenance WHERE kind='source_count'"

# D23: `state` carries every target this run actually probed, including
# (D40) 16 distinct (host,port) pairs with no seed record of its own -
# `seed` never carries a row `state` lacks (checked at load time by every
# fixture and by the real census), so this is a one-directional gap, never a
# mismatch in the other direction. The reconciliation itself (which of these
# are an upstream capture defect vs. genuinely unexplained) lives in
# derivations.seedless_state_reconciliation, shared with funnel.py's own
# probe-targets gloss so the two screens can never name a different cause or
# a different count for the same gap.


def seedless_state_rows(conn):
    """({snapshot: count}, total) - targets in `state` with no matching
    `seed` row, named here rather than silently absorbed into a bigger
    number by choosing the `state` grain (D23's requirement 2)."""
    rec = derivations.seedless_state_reconciliation(conn)
    return rec["by_snapshot"], rec["total"]


def dedup_contribution(conn):
    """{(snapshot, arm): targets} - this run's contribution to the
    deduplicated union: the SAME per-run figure funnel.composition() renders
    in the composition strip under every funnel stage. D38: the funnel's
    strip legitimately disagrees with this screen's own `state`-grain total
    whenever a target is shared across runs (that run's raw count is bigger
    - it counted the target too, but lost the dedup to a later observation
    elsewhere), so the two screens cannot state the SAME number for `state`
    vs the union. They CAN state the same number for the union itself -
    reusing funnel.composition() rather than a second copy of its SQL means
    this figure is identical to the funnel's by construction, never by
    coincidence of fixture choice. A run that lost every one of its targets
    to later observations elsewhere has no row in composition() at all."""
    return {(r["snapshot"], r["arm"]): r["targets"] for r in funnel.composition(conn)}


def list_runs(conn):
    """One row per loaded (snapshot, arm): its target count AT THE `state`
    GRAIN - every target this run actually probed, which is the same grain
    every other per-run count on this screen uses (per_run_bands,
    state_distribution, overlap_matrix) so a run's header can never disagree
    with its own drilldown partition (D23). `state` is a superset of `seed`
    for every run measured so far - some runs carry a `state` row with no
    matching `seed` row (see seedless_state_rows; D40: most of these are an
    upstream capture defect, not a discovered redirect) - so switching
    grains only ever grows a run's count, never shrinks it.
    Also carries code_commit (None if the manifest never carried one),
    per-source counts from the manifest (absence -> an empty dict, never an
    error), and dedup_targets - this run's contribution to the deduplicated
    union (see dedup_contribution), always <= targets."""
    commits = dict(conn.execute(CODE_COMMIT_SQL).fetchall())
    source_counts = {}
    for snapshot, key, value in conn.execute(SOURCE_COUNT_SQL).fetchall():
        source_counts.setdefault(snapshot, {})[key] = int(value)
    dedup = dedup_contribution(conn)
    return [
        {
            "snapshot": snapshot, "arm": arm, "targets": targets,
            "code_commit": commits.get(snapshot),
            "source_counts": source_counts.get(snapshot, {}),
            "dedup_targets": dedup.get((snapshot, arm), 0),
        }
        for snapshot, arm, targets in conn.execute(RUN_LIST_SQL).fetchall()
    ]


# target_id is `authority:port` and is the state table's primary key together
# with snapshot, so within one snapshot it is unique - a self-join on it
# therefore matches each row with itself exactly once on the diagonal
# (a.snapshot == b.snapshot), and counts a true set intersection off it.
# `state`, not `seed` (D23): the same grain as list_runs/per_run_bands/
# state_distribution, so this matrix's diagonal always equals the run's own
# header count instead of contradicting it.
OVERLAP_SQL = (
    "SELECT a.snapshot, b.snapshot, count(*) FROM state a JOIN state b "
    "ON a.target_id = b.target_id WHERE a.snapshot <= b.snapshot "
    "GROUP BY a.snapshot, b.snapshot"
)


def overlap_matrix(conn):
    """(snapshots, {snapshot: {snapshot: shared_target_count}}) - symmetric;
    the diagonal is that run's own target count at the `state` grain, the
    off-diagonal is the count of target_id strings shared by both runs'
    state tables."""
    snapshots = sorted(r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM state"))
    matrix = {a: {b: 0 for b in snapshots} for a in snapshots}
    for a, b, n in conn.execute(OVERLAP_SQL).fetchall():
        matrix[a][b] = n
        matrix[b][a] = n
    return snapshots, matrix


MULTI_RUN_TARGETS_SQL = (
    "SELECT count(*) FROM (SELECT target_id FROM state GROUP BY target_id "
    "HAVING count(DISTINCT snapshot) > 1)"
)
DISTINCT_TARGETS_SQL = "SELECT count(DISTINCT target_id) FROM state"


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
    "names entirely, by construction — a low or even zero shared-target cell "
    "between them is the expected outcome of that selection, not a gap this "
    "census failed to measure."
)


def _seedless_caveat_html(conn):
    """D40: the previous version of this caveat asserted "a redirect's final
    host/path, discovered mid-probe" - a plausible-sounding mechanism the
    data does not support. 14 of the 16 distinct seed-less (host,port)
    pairs on the real census are a hostname with a probed path word glued
    on with no separator (e.g. "guutit.app" + "mcp" -> "guutit.appmcp"),
    every one resolving NXDOMAIN - an upstream capture defect, named here
    with its own examples rather than the retracted redirect story. The
    remaining pairs don't fit that shape; their cause is not established.
    Reconciled against /funnel's own probe-targets total, which is short by
    exactly the distinct count here since its `inventory` table requires a
    matching seed row."""
    rec = derivations.seedless_state_reconciliation(conn)
    total, distinct = rec["total"], rec["distinct_count"]
    if total == 0:
        return ""
    breakdown = "; ".join(f"{_e(s)}: {_n(n)}" for s, n in sorted(rec["by_snapshot"].items()))
    causes = []
    if rec["corrupted"]:
        examples = ", ".join(f"<code>{_e(t)}</code>" for t in rec["corrupted"][:3])
        causes.append(
            f"An upstream capture defect accounts for {_n(len(rec['corrupted']))} "
            "of them: a probed path word glued onto the hostname with no "
            f"separator (e.g. {examples}), each resolving NXDOMAIN — not a "
            "real host."
        )
    if rec["unexplained"]:
        examples = ", ".join(f"<code>{_e(t)}</code>" for t in rec["unexplained"])
        causes.append(
            f"The remaining {_n(len(rec['unexplained']))} ({examples}) do not "
            "match that shape — cause not established."
        )
    probe_targets = funnel.header_counts(conn)["probe_targets"]
    return (
        '<div class="caveat">'
        f"Counted at the <code>state</code> grain — every target a run actually "
        f"probed. {_n(total)} of these targets have no matching <code>seed</code> "
        f"row ({_n(distinct)} distinct host:port pairs — <code>state</code> "
        f"counts one per run that saw it): {breakdown}. {' '.join(causes)} "
        f"<code>/funnel</code>'s {_n(probe_targets)} probe targets is exactly "
        f"{_n(distinct)} short of this screen's distinct target count, because "
        "its <code>inventory</code> table requires a matching seed row."
        "</div>"
    )


def _nickname_word(snapshot):
    """'2026-08-16-...' -> 'web', via the same `short_run_label` nickname
    every matrix axis already renders - never a second, independent guess
    at what a snapshot id means."""
    return load.short_run_label(snapshot).split(" ", 1)[1]


def _by_construction_pair(a, b):
    """True for a (web, delta) pair of DIFFERENT snapshots - the one
    overlap cell DASHBOARD.md and the mockup single out as low/zero BY
    CONSTRUCTION (a delta arm is selected to be precisely the names its
    paired web run did not have), never a measurement gap. Marked with
    `.mx td.z` (D42) so the cell reads as "expected", not "missing"."""
    return a != b and {_nickname_word(a), _nickname_word(b)} == {"web", "delta"}


def _matrix_cell_class(a, b):
    if a == b:
        return " d"
    if _by_construction_pair(a, b):
        return " z"
    return ""


def _overlap_card_html(conn):
    snapshots, matrix = overlap_matrix(conn)
    multi, total = multi_run_share(conn)
    pct = round(100 * multi / total, 1) if total else 0

    if not snapshots:
        return cards.render_raw_card(
            "<h3>0 runs loaded</h3>"
            '<p class="means">No snapshot is loaded yet — nothing to compare.</p>'
        )

    labels = {s: load.short_run_label(s) for s in snapshots}
    header_cells = "".join(f'<th class="n">{_e(labels[s])}</th>' for s in snapshots)
    body_rows = []
    for a in snapshots:
        cells = "".join(
            f'<td class="n{_matrix_cell_class(a, b)}">{_n(matrix[a][b])}</td>' for b in snapshots
        )
        body_rows.append(f"<tr><th>{_e(labels[a])}</th>{cells}</tr>")

    return cards.render_raw_card(
        f"<h3>Only {_n(multi)} of {_n(total)} targets ({pct}%) appear in more than one run</h3>"
        '<p class="means">Two snapshots overlapping heavily would mean one is '
        "mostly re-measuring the other; these mostly don't, because each run's "
        "seed rule selects a different slice of the internet. Every count on "
        "this screen — this matrix, each run's funnel, the drilldown partition "
        "— is the same <code>state</code>-grain count.</p>"
        f'<table class="mx"><thead><tr><th></th>{header_cells}</tr></thead>'
        f"<tbody>{''.join(body_rows)}</tbody></table>"
        f'<div class="caveat">{_ARM_CAVEAT}</div>'
        f"{_seedless_caveat_html(conn)}"
        "<details><summary>show the query</summary><pre>"
        f"{_e(OVERLAP_SQL)};\n{_e(derivations.SEEDLESS_STATE_SQL)}</pre></details>"
        f"{cards.followups_html(OVERLAP_SQL, [f'Which {_n(multi)} targets are shared across more than one run?'])}"
    )


_BAND_LABELS = {**derive.CONFIDENCE_LABELS, **derive.ACCESS_LABELS}


def _mini_bands_html(bands, order):
    return "".join(
        f'<div class="band"><div class="k">{_e(_BAND_LABELS.get(band, band))}</div>'
        f'<div class="v">{_n(bands[band])}</div></div>'
        for band in order
        if band in bands
    )


def _per_run_funnel_html(conn, run):
    snapshot = run["snapshot"]
    confidence, access, total = per_run_bands(conn, snapshot)
    if run["source_counts"]:
        # D35: this is NOT a partition of `total` - a name listed by more
        # than one source (e.g. two registries surveying the same server)
        # counts once per source here, so the breakdown can sum higher than
        # the run's own target count (measured on the real census: the
        # registry arm's sources sum to 13,953 against a stated 9,764
        # targets). Printing the sum beside the total is what keeps a reader
        # from reading this list as a partition.
        parts = " &middot; ".join(
            f"{_e(k)}: {_n(v)}" for k, v in sorted(run["source_counts"].items())
        )
        sources_sum = sum(run["source_counts"].values())
        sources = (
            f"Sources (not a partition — a target may be listed by more than "
            f"one): {parts}, summing to {_n(sources_sum)} against {_n(total)} targets"
        )
    else:
        sources = "no per-source breakdown recorded on this manifest"
    dedup = run["dedup_targets"]
    union_note = (
        f' &middot; {_n(dedup)} in the deduplicated union'
        if dedup == total else
        f' &middot; {_n(dedup)} in the deduplicated union '
        f'({_n(total - dedup)} lost to a later observation elsewhere — see /funnel)'
    )
    return (
        '<div class="run-funnel">'
        f'<h4>{_e(snapshot)} <span class="n">{_e(run["arm"])} &middot; {_n(total)} targets'
        f'{union_note}</span></h4>'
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
        f"{len(runs)} runs, funneled separately — never summed into one trend"
        if len(runs) != 1 else "1 run loaded, funneled on its own"
    )
    funnels = "".join(_per_run_funnel_html(conn, r) for r in runs)
    return cards.render_raw_card(
        f"<h3>{heading}</h3>"
        '<p class="means">Each run\'s own mcp_confidence/access split, computed '
        "from that run's raw probe results alone — never merged with any other "
        "run, and never added together into a combined number.</p>"
        f'<div class="run-funnels">{funnels}</div>'
    )


def render_runs_body(conn):
    """The full `<section id="runs">` body: the overlap matrix card (mockup's
    first #runs card), D12's comparability-gated diff card(s) (mockup's
    second #runs card), D13/D33's retracted-verdict card(s) (mockup's third
    #runs card, read from the census DB's `verdicts` table - never the
    `state` table), and the per-run funnels card the story requires."""
    body = (
        _overlap_card_html(conn) + diff.render_diff_cards_html(conn)
        + retractions.render_retracted_cards_html(conn) + _funnels_card_html(conn)
    )
    return (
        '<section id="runs"><h2>How the runs relate '
        '<span class="n">arms are not versions</span></h2>' + body + "</section>"
    )


# --- rendering: single-run drilldown -------------------------------------------

_DRILL_STATE_HEADERS = ["State", "Targets", "% of run"]


def _drill_state_card_html(conn, snapshot, run_total):
    """The mockup's #drill state partition, rewritten (D21) to name the
    FINDING with its number - the axis-only heading ("The state partition
    for <snapshot>") this replaces is exactly what render_card's own
    no-number guard raises on.

    `run_total` is the SAME `state`-grain count the drilldown header prints
    (list_runs' `targets` field), passed in rather than re-derived from this
    card's own rows (D23): a card whose partition target is its own row sum
    can never disagree with itself, which is exactly how a header count and
    a partition total drifted apart silently before this story. Checking
    against the header's own number means a future drift raises
    `cards.PartitionMismatch` instead of rendering two different totals on
    one page.
    """
    card = derivations.drill_state_distribution(conn, snapshot, top_n=DRILL_TOP_N)
    top_state, top_count, top_pct = card.rows[0]
    heading = (
        f"{_e(top_state)} is the largest state in {_e(snapshot)} — "
        f"{_n(top_count)} of {_n(run_total)} targets ({top_pct})"
    )
    return cards.render_card(
        heading,
        "Percentages are shown here because this is a single run, where the "
        "denominator means something. Counted at the state grain, the same "
        "total the run header above prints.",
        card,
        headers=_DRILL_STATE_HEADERS,
        numeric_columns={"targets", "pct"},
        gloss={"state": derive.STATE_GLOSS},
        partition=cards.PartitionSpec(column="targets", expected_total=run_total, label="Total"),
        followups=[f"Why does {top_state} dominate {snapshot}?"],
        anchor=f"drill-state-{snapshot}",
    )


def render_drilldown_body(conn, snapshot, extra_html=""):
    """The `<section id="drill">` header + state card for one run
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
    commit = _short_commit(run["code_commit"])
    subtitle = f'arm: {run["arm"]} &middot; {_n(run["targets"])} targets &middot; code_commit {_e(commit)}'
    card_html = _drill_state_card_html(conn, snapshot, run["targets"])
    return (
        f'<section id="drill"><h2>{_e(snapshot)} <span class="n">{subtitle}</span></h2>'
        f"{card_html}{extra_html}</section>"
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
