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
import re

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

# D82: the overlap card's own followup asks "Which N targets are shared
# across more than one run?" but used to be seeded with OVERLAP_SQL, whose
# columns are (snapshot, snapshot, count) - it names no target at all, so
# the question it's attached to is unanswerable by it. This lists the
# target_id itself plus which snapshots saw it, the thing the question asks.
MULTI_RUN_TARGET_LIST_SQL = (
    "SELECT target_id, group_concat(DISTINCT snapshot) AS snapshots, "
    "count(DISTINCT snapshot) AS run_count FROM state "
    "GROUP BY target_id HAVING run_count > 1 ORDER BY run_count DESC, target_id"
)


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
    matching seed row.

    D52: `corrupted`/`unexplained` are lists of DISTINCT (host,port) pairs
    (`distinct_count`'s own grain), not of the per-observation `total` above
    them - the previous wording ("accounts for 14 of them" / "the remaining
    2") let "of them" and "remaining" read as fractions of `total`, where
    19-14 is 5, not 2. Every count below now names `distinct` by name in the
    same clause, so a reader is never left to guess which of the two figures
    a fraction is being taken of."""
    rec = derivations.seedless_state_reconciliation(conn)
    total, distinct = rec["total"], rec["distinct_count"]
    if total == 0:
        return ""
    breakdown = "; ".join(f"{_e(s)}: {_n(n)}" for s, n in sorted(rec["by_snapshot"].items()))
    causes = []
    if rec["corrupted"]:
        examples = ", ".join(f"<code>{_e(t)}</code>" for t in rec["corrupted"][:3])
        causes.append(
            f"Of the {_n(distinct)} distinct pairs, an upstream capture defect "
            f"accounts for {_n(len(rec['corrupted']))}: a probed path word glued "
            f"onto the hostname with no separator (e.g. {examples}), each "
            "resolving NXDOMAIN — not a real host."
        )
    if rec["unexplained"]:
        examples = ", ".join(f"<code>{_e(t)}</code>" for t in rec["unexplained"])
        causes.append(
            f"The remaining {_n(len(rec['unexplained']))} of those {_n(distinct)} "
            f"distinct pairs ({examples}) do not match that shape — cause not "
            "established."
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


def _matrix_cell_class(a, b):
    if a == b:
        return " d"
    if load.is_web_delta_pair(a, b):
        return " z"
    return ""


def _overlap_card_html(overlap_data):
    snapshots, matrix = overlap_data["snapshots"], overlap_data["matrix"]
    multi, total = overlap_data["multi"], overlap_data["total"]
    pct = round(100 * multi / total, 1) if total else 0

    if not snapshots:
        return cards.render_raw_card(
            "<h3>0 runs loaded</h3>"
            '<p class="means">No snapshot is loaded yet — nothing to compare.</p>'
        )

    labels = {s: load.short_run_label(s) for s in snapshots}
    header_cells = "".join(
        f'<th class="n">{cards.run_link_html(s, labels[s])}</th>' for s in snapshots
    )
    body_rows = []
    for a in snapshots:
        cells = "".join(
            f'<td class="n{_matrix_cell_class(a, b)}">'
            f'{cards.run_link_html(a, _n(matrix[a][b])) if a == b else _n(matrix[a][b])}</td>'
            for b in snapshots
        )
        body_rows.append(f"<tr><th>{cards.run_link_html(a, labels[a])}</th>{cells}</tr>")

    return cards.render_raw_card(
        f"<h3>Only {_n(multi)} of {_n(total)} targets ({pct}%) appear in more than one run</h3>"
        '<p class="means">Two snapshots overlapping heavily would mean one is '
        "mostly re-measuring the other; these mostly don't, because each run's "
        "seed rule selects a different slice of the internet. Every RAW "
        "per-run count on this screen — this matrix, each run's funnel "
        "headline, the drilldown partition — is the same <code>state</code>"
        "-grain count; where a run's funnel headline differs from its "
        "deduplicated-union contribution, that second, DIFFERENT-grain "
        "figure is printed right beside it, never in place of it.</p>"
        f'<table class="mx"><thead><tr><th></th>{header_cells}</tr></thead>'
        f"<tbody>{''.join(body_rows)}</tbody></table>"
        f'<div class="caveat">{_ARM_CAVEAT}</div>'
        f"{overlap_data['seedless_caveat_html']}"
        "<details><summary>show the query</summary><pre>"
        f"{_e(OVERLAP_SQL)};\n{_e(derivations.SEEDLESS_STATE_SQL)}</pre></details>"
        f"{cards.followups_html(MULTI_RUN_TARGET_LIST_SQL, [f'Which {_n(multi)} targets are shared across more than one run?'])}"
    )


_BAND_LABELS = {**derive.CONFIDENCE_LABELS, **derive.ACCESS_LABELS}


def _mini_bands_html(bands, order):
    return "".join(
        f'<div class="band"><div class="k">{_e(_BAND_LABELS.get(band, band))}</div>'
        f'<div class="v">{_n(bands[band])}</div></div>'
        for band in order
        if band in bands
    )


def _per_run_funnel_data(conn, run):
    """RV13: the data `_per_run_funnel_html` needs for one run, computed
    once in `build_runs_payload` - `_per_run_funnel_html` becomes a pure
    function of this dict, no connection required."""
    snapshot = run["snapshot"]
    confidence, access, total = per_run_bands(conn, snapshot)
    return {"run": run, "confidence": confidence, "access": access, "total": total}


def _per_run_funnel_html(run_data):
    run, confidence, access, total = (
        run_data["run"], run_data["confidence"], run_data["access"], run_data["total"]
    )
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
        f'<h4>{cards.run_link_html(run["snapshot"])} <span class="n">{_e(run["arm"])} &middot; {_n(total)} targets'
        f'{union_note}</span></h4>'
        f'<p class="gloss">{sources}</p>'
        f'<div class="bands">{_mini_bands_html(confidence, _CONFIDENCE_ORDER)}</div>'
        f'<div class="bands">{_mini_bands_html(access, _ACCESS_ORDER)}</div>'
        "</div>"
    )


def _funnels_state_counts_sql_for(snapshot):
    """`STATE_COUNTS_SQL` with `snapshot` embedded as a literal (D91, same
    fix as D104's `_diff_targets_sql_for`) - the placeholder form is not
    runnable as shown text, and names no run when copied out of the card."""
    return f"SELECT mcp_state, count(*) FROM state WHERE snapshot={derivations._sql_literal(snapshot)} GROUP BY mcp_state"


def _funnels_card_html(runs, per_run):
    if not runs:
        return ""
    heading = (
        f"{len(runs)} runs, funneled separately — never summed into one trend"
        if len(runs) != 1 else "1 run loaded, funneled on its own"
    )
    funnels = "".join(_per_run_funnel_html(rd) for rd in per_run)
    queries = ";\n".join(_funnels_state_counts_sql_for(r["snapshot"]) for r in runs)
    return cards.render_raw_card(
        f"<h3>{heading}</h3>"
        '<p class="means">Each run\'s own mcp_confidence/access split, computed '
        "from that run's raw probe results alone — never merged with any other "
        "run, and never added together into a combined number.</p>"
        f'<div class="run-funnels">{funnels}</div>'
        f"<details><summary>show the query</summary><pre>{_e(queries)}</pre></details>"
    )


def build_runs_payload(conn):
    """RV13: every value `render_runs_payload` needs to build the exact
    `<section id="runs">` HTML `render_runs_body` has always produced. The
    diff and retracted-verdict cards (D12/D13, `diff.py`/`retractions.py`)
    stay those modules' own contract - out of this story's scope, so their
    already-rendered HTML is carried through the payload as-is, the same way
    `funnel.build_payload` carries `watch_reader`'s output through
    unmodified."""
    snapshots, matrix = overlap_matrix(conn)
    multi, total = multi_run_share(conn)
    runs = list_runs(conn)
    per_run = [_per_run_funnel_data(conn, r) for r in runs]
    return {
        "overlap": {
            "snapshots": snapshots, "matrix": matrix, "multi": multi, "total": total,
            "seedless_caveat_html": _seedless_caveat_html(conn),
        },
        "runs": runs,
        "per_run": per_run,
        "diff_html": diff.render_diff_cards_html(conn),
        "retracted_html": retractions.render_retracted_cards_html(conn),
        "loaded_arms": set(funnel._arm_run_counts(conn)),
    }


def render_runs_body(conn):
    """`render_runs_payload(build_runs_payload(conn))` - see there for what
    each half owns. Kept as the entry point `server.py` calls so the route
    is unaffected by the RV13 split."""
    return render_runs_payload(build_runs_payload(conn))


def render_runs_payload(payload_):
    """The full `<section id="runs">` body: the overlap matrix card (mockup's
    first #runs card), D12's comparability-gated diff card(s) (mockup's
    second #runs card), D13/D33's retracted-verdict card(s) (mockup's third
    #runs card, read from the census DB's `verdicts` table - never the
    `state` table), and the per-run funnels card the story requires. Takes
    no connection - every fact it needs is already in `payload_`."""
    body = (
        _overlap_card_html(payload_["overlap"]) + payload_["diff_html"]
        + payload_["retracted_html"] + _funnels_card_html(payload_["runs"], payload_["per_run"])
    )
    page = (
        '<section id="runs"><h2>How the runs relate '
        '<span class="n">arms are not versions</span></h2>' + body + "</section>"
    )
    # D55 ran `cards.assert_no_bare_percentage` here - the generic version,
    # which vets a caller-supplied pattern by SHAPE alone and never checks
    # whether an arm name it mentions is one this DB actually has loaded.
    # D71: this route's only percentage is the overlap headline - "a
    # property of the union, not a measurement rate" (DASHBOARD.md) - which
    # names no arm at all, so it is still the one caller-vetted exemption.
    # Routed through funnel's OWN guard now, with `loaded_arms` supplied, so
    # a per-arm rate landing on this page in future (from a card added here
    # that names a real or fake arm) gets the same fake-arm-name check the
    # funnel page already enforces, rather than a permissive shape-only one.
    funnel._assert_no_pooled_percentage(
        page,
        loaded_arms=payload_["loaded_arms"],
        extra_allowed_patterns=(re.compile(r"\([\d.]+%\) appear in more than one run"),),
    )
    return page


# --- rendering: single-run drilldown -------------------------------------------

_DRILL_STATE_HEADERS = ["State", "Targets", "% of run", "Meaning"]

# Findings-led nouns for each of T12's 11 states (mockup.html #drill: "The
# registry arm found 4,170 open MCP servers", never the axis-only "MCP_OPEN
# is the largest state") - phrased from derive.STATE_GLOSS's own meaning so
# the two never drift apart, kept as a mapping only because a plain noun
# phrase reads better in a sentence than the gloss's own clause shape.
_STATE_FINDING_NOUN = {
    "MCP_OPEN": "open MCP servers",
    "MCP_OPEN_UNCONFIRMED": "MCP servers with an unconfirmed handshake",
    "MCP_AUTH_PROTECTED": "MCP servers behind auth",
    "MCP_PRESENT_DISABLED": "MCP servers disabled by their operator",
    "MCP_ENDPOINT_PROBE_FAILED": "located MCP endpoints the probe could not complete",
    "MCP_PRESENT_UNREACHED": "targets with seed evidence of MCP the probe never reached",
    "NOT_MCP_UNVERIFIED": "targets that answered with no MCP evidence",
    "INDETERMINATE_REDIRECT": "targets redirected off-scope",
    "INDETERMINATE_WAF": "targets blocked by a WAF/bot check",
    "INDETERMINATE_TLS": "targets whose TLS handshake failed",
    "UNREACHABLE": "targets with no connection at any layer",
}

# D65: a rate NAME for each state, used by the drill card's cross-arm
# follow-up question ("registry arm's open rate" is legible; "registry arm's
# MCP_OPEN rate" is a topic code wearing a sentence). Falls back to the raw
# state name for any state this dict hasn't been taught yet, same convention
# as `_STATE_FINDING_NOUN.get(state, ...)` above.
_STATE_RATE_WORD = {
    "MCP_OPEN": "open rate",
    "MCP_OPEN_UNCONFIRMED": "unconfirmed-handshake rate",
    "MCP_AUTH_PROTECTED": "auth-protected rate",
    "MCP_PRESENT_DISABLED": "disabled rate",
    "MCP_ENDPOINT_PROBE_FAILED": "probe-failed rate",
    "MCP_PRESENT_UNREACHED": "unreached rate",
    "NOT_MCP_UNVERIFIED": "no-evidence rate",
    "INDETERMINATE_REDIRECT": "redirect rate",
    "INDETERMINATE_WAF": "WAF-block rate",
    "INDETERMINATE_TLS": "TLS-failure rate",
    "UNREACHABLE": "unreachable rate",
}


def _state_rate_by_arm(conn, state):
    """[(arm, n, total, pct)] for one mcp_state, over the SAME `state`-table
    grain the drilldown declares ("Counted at the state grain") - grouped by
    arm, the same per-arm shape funnel.mcp_open_rate_by_arm uses for
    MCP_OPEN specifically (there, deliberately, over the deduplicated union -
    a per-arm rate over the funnel's own inventory), generalised here to
    whichever state actually dominates a given run's drilldown.

    D52: this used to read `inventory_derived` (the deduplicated union),
    which disagrees with the state grain whenever an arm loses rows to
    dedup - the drilldown declares "Counted at the state grain" then quoted
    a dedup-union rate under that declaration (10.3% vs the true state-grain
    10.7% on the real census's censys_web arm). Reading `state` instead
    makes the contrast figure actually be what the sentence above it claims."""
    rows = conn.execute(
        "SELECT arm, sum(CASE WHEN mcp_state=? THEN 1 ELSE 0 END), count(*) "
        "FROM state GROUP BY arm",
        (state,),
    ).fetchall()
    return [
        (arm, n, total, round(100 * n / total, 1) if total else 0.0)
        for arm, n, total in rows
    ]


def _source_breakdown_sql(snapshot, state, host_grain=False):
    """D82: the drill card's "which source contributed the most {state}
    targets" followup used to be seeded with `card.sql`
    (`derivations.drill_state_distribution`) - a state/targets/pct/meaning
    partition for one snapshot with no source column whatsoever, so the
    question it's attached to can't be answered by re-running it. `seed`
    carries each target's own source list (D01); this joins it back to
    `state` (same snapshot, same winning `mcp_state`) and fans it out with
    `json_each(sources)`, so a source name is a real column in the result
    set.

    D105: this used to group by `derive._FAMILY_EXPR` (the part of
    `sources[].source` before its first ':'), which is a FAMILY name, not a
    source name - the registry arm's eight real sources (registry:official,
    registry:pulsemcp, ...) all collapse to one row, 'registry', while the
    question right next to this SQL says "the 8 sources". The question's
    own count comes from `provenance` rows keyed by the FULL source string
    (`_source_count_rows` in load.py), so the breakdown must group by that
    same full string to be answerable by re-running it.

    REOPENED: grouping by full source string over a plain JOIN still drops
    any source that seeded targets but landed none of them in `state`
    unioned across all sources feeding a snapshot's seed rows,
    LEFT JOINed against the (source, target) hits that actually won
    `mcp_state=state` - a zero-contribution source keeps its row, with
    `count()` reading 0 from the unmatched LEFT JOIN instead of the row
    disappearing outright.

    D100: the question this seeds is phrased in whatever noun
    `_STATE_FINDING_NOUN` gives `top_state` - when that noun is a "servers"
    noun, D69 already established the number beside it must be a distinct
    HOST count, not a probe-target count, but this query kept counting
    `target_id` regardless of noun. `host_grain` switches the aggregate to
    `count(DISTINCT hit.host)` under a `hosts` column (matching the naming
    `_paas_zone_open_source_breakdown_sql` already uses for the same
    grain), so the noun and the seeded column agree."""
    lit_snapshot = derivations._sql_literal(snapshot)
    lit_state = derivations._sql_literal(state)
    count_col = "hosts" if host_grain else "targets"
    count_expr = "count(DISTINCT hit.host)" if host_grain else "count(hit.target_id)"
    return (
        f"SELECT src.source AS source, {count_expr} AS {count_col} "
        "FROM (SELECT DISTINCT json_extract(s.value,'$.source') AS source "
        "FROM seed sd, json_each(sd.sources) s "
        f"WHERE sd.snapshot = {lit_snapshot}) src "
        "LEFT JOIN (SELECT st.target_id AS target_id, st.host AS host, "
        "json_extract(s.value,'$.source') AS source "
        "FROM state st JOIN seed sd "
        "ON sd.target_id = st.target_id AND sd.snapshot = st.snapshot, "
        "json_each(sd.sources) s "
        f"WHERE st.snapshot = {lit_snapshot} AND st.mcp_state = {lit_state}) hit "
        "ON hit.source = src.source "
        f"GROUP BY src.source ORDER BY {count_col} DESC"
    )


def _arm_rate_sql(state):
    """D100: `arm_followup` (below) quotes two ARM-grain percentages -
    `own_arm_pct`/`contrast_pct`, both computed by `_state_rate_by_arm` - but
    was seeded with `card.sql` (`drill_state_distribution`), a partition
    scoped to this ONE snapshot that has no notion of an arm pooled across
    its other loaded runs, let alone a second arm to contrast against. This
    mirrors `_state_rate_by_arm`'s own grouping so the question's numbers are
    reproducible by re-running the query attached to it - `pct` is rounded in
    SQL the same way `_state_rate_by_arm` rounds it in Python (both round the
    same double; verified to agree on every rate this module renders)."""
    lit_state = derivations._sql_literal(state)
    return (
        "SELECT arm, "
        f"sum(CASE WHEN mcp_state = {lit_state} THEN 1 ELSE 0 END) AS n, "
        "count(*) AS total, "
        "round(100.0 * sum(CASE WHEN mcp_state = "
        f"{lit_state} THEN 1 ELSE 0 END) / count(*), 1) AS pct "
        "FROM state GROUP BY arm"
    )


def _further_states_details_html(conn, snapshot, top_n):
    """The remaining states a drilldown's top-N table collapses into one
    'N further states' row, made individually reachable in a <details> -
    D45: seven states (937 targets on the real registry-arm run) were
    otherwise unreachable anywhere on the dashboard.

    D89: this used to render three headers (State/Targets/% of run) with the
    meaning folded back into the State cell as `<code>` + a `.gloss` span -
    verbatim the shape D60 removed from the PARENT partition table this
    <details> continues, which now has its own Meaning column and renders
    the state cell as plain `class="mono"` (no inline gloss). Matched here:
    same four headers, same `class="mono"` state cell, meaning in its own
    column."""
    rows = conn.execute(
        "SELECT mcp_state, count(*) AS n FROM state WHERE snapshot=? "
        "GROUP BY mcp_state ORDER BY n DESC, mcp_state",
        (snapshot,),
    ).fetchall()
    rest = rows[top_n:]
    if not rest:
        return ""
    total = sum(n for _state, n in rows)
    body_rows = "".join(
        f'<tr><td class="mono">{_e(state)}</td>'
        f'<td class="n">{_n(n)}</td>'
        f'<td class="n">{round(100 * n / total, 1) if total else 0.0}%</td>'
        f"<td>{_e(derive.STATE_GLOSS.get(state, ''))}</td></tr>"
        for state, n in rest
    )
    return (
        f"<details><summary>show all {len(rest)} further states</summary>"
        '<table><thead><tr><th>State</th><th class="n">Targets</th>'
        '<th class="n">% of run</th><th>Meaning</th></tr></thead>'
        f"<tbody>{body_rows}</tbody></table>"
        "</details>"
    )


def _drill_state_card_data(conn, snapshot, run_total):
    """RV13: every value `cards.render_card` needs for the mockup's #drill
    state partition, rewritten (D21) to name the
    FINDING with its number - the axis-only heading ("The state partition
    for <snapshot>") this replaces is exactly what render_card's own
    no-number guard raises on. D45: further rewritten off a second
    axis-only heading ("MCP_OPEN is the largest state") the mockup itself
    never has - its own #drill heading names what was found ("The registry
    arm found 4,170 open MCP servers") with a cross-arm comparison, which
    this restores for WHATEVER state actually dominates a given run, not
    only MCP_OPEN.

    D66: the heading's grammatical subject used to be the ARM
    ("The {arm} arm found...") while `top_count`/`top_pct` are computed by
    `drill_state_distribution`, which is scoped to this one SNAPSHOT - wrong
    on every arm with more than one loaded run (the arm's real rate can
    only be read off `_state_rate_by_arm`, which sums across ALL of that
    arm's snapshots). Invisible whenever an arm happens to have exactly one
    loaded run, which is exactly why it survived on the registry arm.
    Subject is now the RUN, whose denominator (`run_total`, this snapshot's
    own row count) is what the numbers actually are.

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
    top_state, top_count, top_pct, _top_meaning = card.rows[0]
    arm_row = conn.execute("SELECT arm FROM state WHERE snapshot=? LIMIT 1", (snapshot,)).fetchone()
    arm = arm_row[0] if arm_row else snapshot
    noun = _STATE_FINDING_NOUN.get(top_state, f"targets in {_e(top_state)} state")
    # D69: `top_count` is a probe-target count (`state`'s own grain, one row
    # per host:port). Every noun above that says "servers" must instead be
    # counted at HOST grain - a probe target is not a server (the funnel's
    # own caveat: "one physical machine can be counted under two target
    # ids"), and on the real census this was 1.9x on the delta arm's
    # MCP_AUTH_PROTECTED headline. `headline_count` stays `top_count` for
    # every other noun (already phrased as "targets").
    #
    # D86: `top_pct` (from drill_state_distribution) is ALWAYS a target-grain
    # rate (n / sum(n) over `state`, one row per host:port) - D69 changed the
    # subject of a "server" heading to a host-grain count but left this
    # percentage untouched, so the rendered pair (host-grain count,
    # target-grain rate) matched neither grain's own true rate. Whenever the
    # noun is host-scoped, the percentage - and the denominator named beside
    # it - must be host-scoped too: `heading_pct`/`heading_scope` below are
    # always derived from the SAME query as `headline_count`, never `top_pct`.
    headline_count = top_count
    heading_pct = top_pct
    heading_scope = "everything it probed"
    grain_note = ""
    if "server" in noun:
        headline_count = conn.execute(
            "SELECT count(DISTINCT host) FROM state WHERE snapshot=? AND mcp_state=?",
            (snapshot, top_state),
        ).fetchone()[0]
        host_total = conn.execute(
            "SELECT count(DISTINCT host) FROM state WHERE snapshot=?", (snapshot,),
        ).fetchone()[0]
        heading_pct = f"{round(100 * headline_count / host_total, 1) if host_total else 0.0}%"
        heading_scope = "every host it probed"
        if headline_count != top_count:
            grain_note = (
                f" The heading counts {_n(headline_count)} distinct hosts (host grain) - "
                f"the table below counts {_n(top_count)} probe targets (probe-target grain), "
                "because one host can run MCP on more than one port."
            )
    heading = (
        f"The {_e(snapshot)} run found {_n(headline_count)} {noun} — {heading_pct} of "
        f"{heading_scope}"
    )

    top_pct_float = round(100 * top_count / run_total, 1) if run_total else 0.0
    meaning = (
        "Percentages are shown here because this is a single run, where the "
        "denominator means something. Counted at the state grain, the same "
        "total the run header above prints." + grain_note
    )
    # D94: `_state_rate_by_arm` is queried once and read for BOTH sides - the
    # follow-up below used to pair this figure's contrast side (a genuine
    # arm-grain rate, summed across every loaded run of `contrast_arm`) with
    # `top_pct_float` for the SUBJECT side, which is this one RUN's rate -
    # correct only by accident when `arm` happens to have exactly one loaded
    # run. `own_arm_pct` is the same arm-grain query the contrast side
    # already uses, so both sides of the follow-up share a grain.
    rates_by_arm = _state_rate_by_arm(conn, top_state)
    own_arm_pct = next((r[3] for r in rates_by_arm if r[0] == arm), top_pct_float)
    other_rates = [r for r in rates_by_arm if r[0] != arm and r[2] > 0]
    if other_rates:
        contrast_arm, _count, contrast_total, contrast_pct = max(
            other_rates, key=lambda r: abs(r[3] - top_pct_float)
        )
        # D71: this rate is read from `state`, grouped by arm alone - when
        # `contrast_arm` has more than one loaded run (censys_web pools its
        # 08-16 web run and its 08-17 delta run), it IS a weighted average
        # across near-disjoint populations, the exact thing DASHBOARD.md's
        # founding rule forbids pooling silently. Naming the run count and
        # the grain unconditionally (never only when it happens to exceed
        # one) is what keeps the disclosure from depending on a branch that
        # could silently stop firing.
        contrast_n_runs = funnel._arm_run_counts(conn).get(contrast_arm, 1)
        run_word = "run" if contrast_n_runs == 1 else "runs"
        target_word = "probe target" if contrast_total == 1 else "probe targets"
        meaning += (
            f" For comparison, {contrast_pct}% of the {_e(contrast_arm)} arm sees "
            f"{_e(top_state)} at the state grain across {_n(contrast_n_runs)} "
            f"loaded {run_word} ({_n(contrast_total)} {target_word}), against "
            f"{top_pct_float}% in this one run."
        )

    # D65: the follow-ups used to be `{top_state}` template substitutions
    # ("Why does MCP_OPEN dominate <snapshot>?") - not a question a person
    # would ask, and neither the cross-arm comparison nor the source count
    # the mockup's own approved follow-ups name. Both are now real,
    # computed figures: one contrasts THIS arm's rate against whichever
    # other loaded arm diverges most (the same pair `other_rates`/
    # `contrast_arm` above already picked for the "For comparison"
    # sentence), one names how many sources fed this run.
    rate_word = _STATE_RATE_WORD.get(top_state, f"{top_state} rate")
    if other_rates:
        # D94: compare the two ARM-grain rates (own_arm_pct, contrast_pct),
        # never the run-grain top_pct_float - a comparator built off the
        # wrong grain can point the wrong way even when the follow-up text
        # is fixed to print the right number.
        if own_arm_pct > contrast_pct:
            comparator = "higher than"
        elif own_arm_pct < contrast_pct:
            comparator = "lower than"
        else:
            comparator = "the same as"
        # D111: was "N% of the ARM arm's RATE" on both sides - grammatically
        # a percentage OF a rate, and it repeated the rate noun once per
        # arm. Rephrased into the mockup's own possessor-then-parenthesised-
        # rate wording (mockup.html #drill: "Why is the registry
        # arm's open rate so much higher than the host arm's?") - the second
        # mention elides the rate noun, same as the mockup, since the
        # possessive alone already points back to it. Both figures stay
        # arm-grain (`own_arm_pct`/`contrast_pct`, unchanged from D94).
        # `_PER_ARM_PCT_RE` (funnel.py) was widened for this exact shape -
        # "the ARM arm's [rate word] (N%)" - keyed on the same "the ARM
        # arm's" possessor its existing shape already vets against
        # `loaded_arms`, so a fake or unloaded arm name here still isn't
        # given a free pass.
        arm_followup = (
            f"Why is the {arm} arm's {rate_word} ({own_arm_pct}%) so much "
            f"{comparator} the {contrast_arm} arm's ({contrast_pct}%)?"
        )
    else:
        arm_followup = (
            f"Would the {arm} arm's {rate_word} look different against another "
            "arm — none else is loaded to compare against yet?"
        )
    source_count = conn.execute(
        "SELECT count(*) FROM provenance WHERE kind='source_count' AND snapshot=?",
        (snapshot,),
    ).fetchone()[0]
    if source_count:
        source_noun = "source" if source_count == 1 else "sources"
        source_followup = (
            f"Which of the {source_count} {source_noun} feeding {snapshot} "
            f"contributed the most {noun}?"
        )
    else:
        source_followup = f"Which source contributed the most {noun} to {snapshot}?"
    # D82: `render_card`'s own `followups=` would seed EVERY question with
    # the SAME `card.sql` if left as plain strings - source_followup asks
    # "which source", and this card's SQL has no source column at all.
    # D100: arm_followup was left on that same default under the reasoning
    # that a "why" question about the card's own partition needs nothing
    # more - but D65 put the CONTRAST ARM's pooled rate into that question,
    # and a single-snapshot partition never carries a second arm's number.
    # Both are now given as `(question, sql)` pairs, each with a query that
    # actually has the column(s) its own question quotes.
    state_followups = [
        (arm_followup, _arm_rate_sql(top_state)),
        (source_followup, _source_breakdown_sql(snapshot, top_state, host_grain="server" in noun)),
    ]

    # D60: reverses D35's own decision (#5) to omit the tfoot's percentage
    # total outright - the tfoot now prints the arithmetic sum of the body
    # rows' OWN rounded percentages (via PartitionSpec.pct_column below),
    # never a hardcoded "100%". Rounding each row's percentage independently
    # means that sum is not always a clean 100.0; this note names the gap
    # next to the total it qualifies rather than leaving a reader to notice
    # the tfoot doesn't say 100% and wonder why.
    # D88: this used to go in via `details_note`, which `cards.render_card`
    # puts INSIDE the collapsed "show the query" <details> - a reader sees
    # the honest-but-odd 100.1% total with no explanation beside it unless
    # they open the SQL. Prepended to `extra_html` instead, it renders right
    # after the table, outside every <details> on the card.
    clean_total = 100.0
    pct_sum = round(sum(float(row[2].rstrip("%")) for row in card.rows), 1)
    partition_note_html = ""
    if pct_sum != clean_total:
        partition_note_html = (
            '<p class="note">'
            f"The % column sums to {pct_sum}%, not {clean_total}% - each row is rounded to "
            "one decimal place independently, and the rounding is not forced to a clean total."
            "</p>"
        )

    return {
        "heading": heading,
        "meaning": meaning,
        "card": card,
        "headers": _DRILL_STATE_HEADERS,
        "numeric_columns": {"targets", "pct"},
        "mono_columns": {"state"},
        "partition": cards.PartitionSpec(
            column="targets", expected_total=run_total, label="Total", pct_column="pct"
        ),
        "extra_html": partition_note_html + _further_states_details_html(conn, snapshot, DRILL_TOP_N),
        "followups": state_followups,
        "anchor": f"drill-state-{snapshot}",
        "snapshot": snapshot,
    }


def _drill_state_card_html(card_data):
    return cards.render_card(**card_data)


def build_drilldown_payload(conn, snapshot):
    """RV13: every value `render_drilldown_payload` needs for one run's
    drilldown - `run` (None when `snapshot` names no loaded run), the
    `_drill_state_card_data` kwargs, and the set of loaded arms the page's
    own pooled-percentage guard checks against. Takes no connection at
    render time - `render_drilldown_payload` is pure over this dict."""
    runs = {r["snapshot"]: r for r in list_runs(conn)}
    run = runs.get(snapshot)
    if run is None:
        return {"run": None}
    return {
        "run": run,
        "card_data": _drill_state_card_data(conn, snapshot, run["targets"]),
        "loaded_arms": set(funnel._arm_run_counts(conn)),
    }


def render_drilldown_body(conn, snapshot, extra_html="", note=None, picker_html=""):
    """`render_drilldown_payload(build_drilldown_payload(...), ...)` - see
    there for what each half owns. Kept as the entry point `server.py`
    calls so the route is unaffected by the RV13 split."""
    return render_drilldown_payload(
        build_drilldown_payload(conn, snapshot), snapshot,
        extra_html=extra_html, note=note, picker_html=picker_html,
    )


def render_drilldown_payload(payload_, snapshot, extra_html="", note=None, picker_html=""):
    """The `<section id="drill">` header + state card for one run
    (mockup.html #drill). `picker_html` (D93) is rendered first inside the
    section, ahead of the h2/state-card/follow-ups - it is the one control
    that changes which run the screen is about, so it must precede the
    content it governs rather than trail it. `extra_html` (the chat panel)
    is still appended before the closing tag. Both are rendered by
    server.py and passed in here rather than this module reaching for them
    itself. `note` (D46), when given, is a rejection reason from
    `resolve_snapshot` - rendered the same way targets.py's own
    page/zone/page_size rejection notes are, so a bad `?snapshot=` on this
    route says so instead of rendering "No run selected" with no
    explanation of why the value it was given didn't apply. Takes no
    connection - every fact it needs is already in `payload_`."""
    note_html = f'<p class="null">{_e(note)}</p>' if note else ""
    run = payload_["run"]
    if run is None:
        return (
            f'<section id="drill">{picker_html}<h2>No run selected</h2>'
            f"{note_html}<p>Pick a run below to drill into.</p>{extra_html}</section>"
        )
    commit = _short_commit(run["code_commit"])
    subtitle = f'arm: {run["arm"]} &middot; {_n(run["targets"])} targets &middot; code_commit {_e(commit)}'
    card_html = _drill_state_card_html(payload_["card_data"])
    # D55 checked this on `card_html` alone, before `extra_html` (the chat
    # panel) is appended - the chat renders arbitrary query results the
    # model chose, not developer-authored copy, and a text column
    # legitimately containing a literal '%' would otherwise be a false
    # positive this route has no business raising. That is still true, but
    # D55's own reasoning for the ALLOWED patterns ("on a single run every
    # percentage is legitimate") was wrong for one of them: the "For
    # comparison" clause names a CONTRAST arm's rate, and that arm can carry
    # more than one loaded run of its own (censys_web pools two) - a real
    # weighted average, not a single-run figure, and `assert_no_bare_
    # percentage`'s allowed_patterns never checked the arm name it was
    # exempting against this DB's actually-loaded arms. D71: routed through
    # funnel's own `_assert_no_pooled_percentage` instead, WITH `loaded_arms`
    # - the contrast-arm clause is now phrased to match its per-arm shape
    # ("N% of the ARM arm"), so a fake or unloaded arm name would still trip
    # the bare-'%' check below rather than sailing through unchecked. The
    # remaining patterns name shapes this card renders that are genuinely
    # single-run or name no arm at all, so they stay as explicit exemptions.
    funnel._assert_no_pooled_percentage(
        card_html,
        loaded_arms=payload_["loaded_arms"],
        extra_allowed_patterns=(
            re.compile(r"— [\d.]+% of everything it probed"),
            # D86: the host-grain heading's own single-run rate, over every
            # distinct host this run probed - not a pooled rate, same
            # exemption reasoning as the probe-target-grain pattern above.
            re.compile(r"— [\d.]+% of every host it probed"),
            re.compile(r"against [\d.]+% in this one run"),
            re.compile(r"% of run"),
            re.compile(r'<td class="n">[\d.]+%</td>'),
            # D88: the rounding-explanation note names this SAME run's own
            # tfoot arithmetic (the sum of its own rows' rounded
            # percentages against a clean 100.0) - not a pooled rate, and
            # it now renders outside <details> so it is no longer stripped
            # by `_DETAILS_RE` before this check runs.
            re.compile(r"The % column sums to [\d.]+%, not [\d.]+%"),
            # D94/D111: no exemption for the drill card's cross-arm
            # follow-up question. D65's version needed one because its
            # phrasing didn't match `_PER_ARM_PCT_RE` below; it was a bare
            # regex admitting ANY arm name and ANY number, including the
            # exact defect this guard exists to catch (an arm-labelled run
            # rate). The follow-up is phrased "the ARM arm's RATE (N%)" on
            # both sides (D111: rate word elided on the second mention, the
            # mockup's own register), and `_PER_ARM_PCT_RE` (which validates
            # the captured arm name against `loaded_arms`) strips it like
            # any other per-arm rate - a fake or unloaded arm name in this
            # question would still trip the bare-'%' check below.
        ),
    )
    return (
        f'<section id="drill">{picker_html}'
        f'<h2>{_e(snapshot)} <span class="n">{subtitle}</span></h2>'
        f"{note_html}{card_html}{extra_html}</section>"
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
    """D46: was `SELECT DISTINCT snapshot FROM seed` - a different grain
    than `list_runs`/the picker, both of which read `state` (D23: `state`
    is a strict superset of `seed` on every run measured, so a run whose
    only rows are seed-less would be invisible to the old query but still
    show up in the picker). Harmless while every loaded run has at least one
    `seed` row, latent the day one doesn't."""
    rows = [r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM state ORDER BY snapshot")]
    return rows[-1] if rows else None


def resolve_snapshot(conn, requested):
    """Validate a `snapshot` request param against the loaded runs, the
    same way targets._parse_page/_parse_page_size/_parse_paas_zone validate
    theirs: a missing value falls back to the latest run silently, but an
    explicit value that names no loaded run falls back too - and says so,
    rather than rendering '/drill?snapshot=bogus' as an unlabelled 'No run
    selected' the way it did before D46. Returns (snapshot, note)."""
    known = {r["snapshot"] for r in list_runs(conn)}
    if not requested:
        return latest_snapshot(conn), None
    if requested in known:
        return requested, None
    return latest_snapshot(conn), f"{requested!r} isn't a loaded run — showing the latest."
