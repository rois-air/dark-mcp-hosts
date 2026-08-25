"""RV25: the claimable-endpoints page - RV24's two axes over every run in
`runs/`, plus the provenance line that keeps this page's vintage honest.

RV26: each row expands (a plain `<details>`, no scripting needed) into the
five stages of its own pipeline history in order - seed, probe, classify,
takeover judgement, and a cross-run table showing every run that judged this
same host, so a verdict that moved between runs is visible rather than
silently overwritten by "latest wins". A `run_id` filter narrows the whole
page to one run, server-side, reproducible from the URL alone.

DATA SOURCE: this module reads `runs_dir` through `review.py`'s own
loader/discovery (the same place `/review` reads) - NEVER the census DB.
The DB is built from `snapshots/` and stops at 2026-08-17; `runs_dir` carries
later re-judgements (checked_at moves DNS/RDAP forward without re-probing
MCP), so a union of both would silently blend two different vintages into
one number. This page states its own vintage instead (`provenance` below).

Read-only, like every other consumer of `runs_dir` (R03's own rule): every
file opened here is opened for reading only; nothing is created, truncated
or moved under it.

Rows are NOT deduplicated across runs (unlike the census DB's `inventory`
view) - the same host re-judged in two runs is two rows here, each carrying
its own run_id and its own evidence, because a later re-check can change the
verdict and both facts stay visible.

stdlib only: html, json, os, urllib.parse.
"""
import html
import json
import os
from urllib.parse import parse_qsl

from darkhosts.capture_selection import select_capture as _select_capture

from . import claim_axes, pipeline_reader, review
from .pipeline_reader import SEED_FILE


def _e(value):
    return html.escape(str(value)) if value is not None else ""


def classify_all(rows):
    """Every row `review.load_verdict_rows` returned, tagged with both RV24
    axes and its own run_id - each row classified against the platforms.json
    THAT RUN was actually judged with (`review.resolve_run_platforms_db`),
    never a different run's copy, grouped by `_run_dir` (never target_id,
    which repeats across runs by design).

    RV26: also carries `_run_dir` (which pipeline files to re-open for this
    row's own evidence trail) and the raw verdict fields the two RV24 axes
    don't - `resolution_status`, `rdap_status`, `method`, `confidence`,
    `platform`, `checked_at` - straight off the same row `claim_axes.
    classify_rows` classified, never recomputed. `claim_axes.classify_rows`
    returns exactly one output row per input row in the SAME order, so
    zipping `run_rows` against its own output can never misalign the two."""
    by_run_dir = {}
    for row in rows:
        by_run_dir.setdefault(row["_run_dir"], []).append(row)
    out = []
    for run_dir, run_rows in by_run_dir.items():
        platforms_db, _path, _digest = review.resolve_run_platforms_db(run_dir)
        run_id = os.path.basename(run_dir)
        for raw, classified in zip(run_rows, claim_axes.classify_rows(run_rows, platforms_db or [])):
            classified = dict(classified)
            verdict = raw.get("verdict") or {}
            classified["run_id"] = run_id
            classified["_run_dir"] = run_dir
            classified["resolution_status"] = raw.get("resolution_status")
            classified["rdap_status"] = raw.get("rdap_status")
            classified["method"] = verdict.get("method")
            classified["confidence"] = verdict.get("confidence")
            classified["platform"] = verdict.get("platform")
            classified["checked_at"] = raw.get("checked_at")
            out.append(classified)
    return out


# --- RV26: server-side run_id filter, same drop-and-report contract every --
# other axis in this dashboard uses (targets.py's `_validate_choice`) - an
# unrecognised value never applies silently, it is dropped and named.


def _known_run_ids(runs_dir):
    return [os.path.basename(d) for d in review.discover_run_dirs(runs_dir)]


def parse_run_id_filter(query_string, known_run_ids):
    """(selected_run_id, note) - `selected_run_id` is `""` (unconstrained)
    unless the query string names a run id that is actually loaded;
    `note` is a human-readable rejection reason when a value was given but
    isn't one of `known_run_ids`, else None."""
    raw = dict(parse_qsl(query_string, keep_blank_values=False)).get("run_id", "")
    if not raw:
        return "", None
    if raw in known_run_ids:
        return raw, None
    return "", f"{raw!r} isn't a run id loaded from this runs directory - showing every run."


def _run_filter_form_html(known_run_ids, selected_run_id):
    options = ['<option value="">every run</option>']
    for run_id in known_run_ids:
        selected = " selected" if run_id == selected_run_id else ""
        options.append(f'<option value="{_e(run_id)}"{selected}>{_e(run_id)}</option>')
    return (
        '<form method="get" action="/claimable" class="filters">'
        f'<label>Run<select name="run_id">{"".join(options)}</select></label>'
        '<button type="submit">Apply</button>'
        "</form>"
    )


def provenance(runs_dir, rows=None):
    """How many runs, when their captures were frozen (02_captures.jsonl's
    own `observed_at`), when DNS/RDAP were last re-checked (verdict rows'
    own `checked_at`) and how many names were originally seeded
    (01_seed.json row counts) - every figure read fresh off `runs_dir`, none
    hardcoded. A window with no timestamp anywhere in scope is (None, None),
    never today's date; `seed_size` is None (not 0) when no run in scope
    carries a 01_seed.json at all, so "not recorded" never renders as
    "zero names".

    `rows` (review.load_verdict_rows' own output) may be passed in by a
    caller that already loaded them, so a page render never opens every
    run's 04_verdicts.json twice.

    RV27: the capture window comes from `pipeline_reader.capture_window`,
    never a separate raw scan of 02_captures.jsonl here - that function
    already parses each captures file's `observed_at` values as a side
    effect of the SAME cached, identity-keyed pass `_row_evidence_html`'s
    per-row detail reads use, so this provenance line costs no additional
    full-file scan, and a captures file hardlinked across several
    re-judgement run directories (the real `runs/` layout - a re-check that
    only re-verifies DNS/RDAP without re-probing MCP leaves 02_captures.jsonl
    untouched and hardlinked) is parsed once for the whole page, not once
    per run directory that shares it."""
    run_dirs = review.discover_run_dirs(runs_dir)
    if rows is None:
        rows = review.load_verdict_rows(runs_dir)
    checked = sorted(r["checked_at"] for r in rows if r.get("checked_at"))
    captured = []
    seed_total = 0
    seed_seen = False
    for run_dir in run_dirs:
        window_min, window_max = pipeline_reader.capture_window(run_dir)
        if window_min:
            captured.append(window_min)
        if window_max:
            captured.append(window_max)
        seed_path = os.path.join(run_dir, SEED_FILE)
        if os.path.isfile(seed_path):
            seed_seen = True
            with open(seed_path) as f:
                seed_total += len(json.load(f))
    return {
        "run_count": len(run_dirs),
        "row_count": len(rows),
        "recheck_window": (checked[0], checked[-1]) if checked else (None, None),
        "capture_window": (min(captured), max(captured)) if captured else (None, None),
        "seed_size": seed_total if seed_seen else None,
    }


def vacancy_ladder(classified):
    """[(state, count, prose), ...] in VACANCY_STATES order - every state
    present even at zero (AC2: a missing tier reads as "not measured")."""
    counts = claim_axes.vacancy_counts(classified)
    return [(state, counts[state], claim_axes.VACANCY_PROSE[state])
            for state in claim_axes.VACANCY_STATES]


def tier_ladder(classified):
    """[(tier, count, prose), ...] in CLAIMABILITY_TIERS order - same
    zero-stays-visible rule as vacancy_ladder."""
    counts = claim_axes.takeover_tier_counts(classified)
    return [(tier, counts[tier], claim_axes.CLAIM_TIER_PROSE[tier])
            for tier in claim_axes.CLAIMABILITY_TIERS]


class PartitionMismatch(Exception):
    pass


def _assert_partition(label, ladder, expected_total):
    actual = sum(count for _tier, count, _prose in ladder)
    if actual != expected_total:
        raise PartitionMismatch(
            f"{label} sums to {actual}, expected {expected_total} (population)"
        )


# One sentence per claim mechanism naming what an empty slot DOES and does
# NOT prove - the AC3 bar (DASHBOARD.md RV22): "would I stake a suppressed
# disclosure on this," never "is it usually right." Keyed on the same
# CLAIMABILITY_TIERS this module's own ladder renders, so a tier the ladder
# adds can never be missing a section here.
_CLAIM_MECHANISM_CAVEAT = {
    claim_axes.CLAIM_BUY_DOMAIN:
        "An empty slot here proves the domain is available to register outright; it does "
        "not prove any client is still configured to resolve here after purchase.",
    claim_axes.CLAIM_CLAIMABLE:
        "An empty slot here proves the platform mechanism is documented and applies; it "
        "does not prove the specific slot is still free at claim time - someone else may "
        "register it between judgement and action.",
    claim_axes.CLAIM_EXCLUDED_PROVIDER_ID:
        "No empty slot here proves anything claimable - this exact name can never be "
        "re-claimed under a different account, no matter how vacant it looks.",
    claim_axes.CLAIM_DOCUMENTED_FALSE:
        "An empty slot here proves nothing claimable - the platform itself documents no "
        "reclaim mechanism for this row's evidence shape.",
    claim_axes.CLAIM_UNCONFIRMED:
        "An empty slot here proves nothing either way - whether the mechanism even "
        "applies is itself unconfirmed from this row's evidence.",
    claim_axes.CLAIM_NOT_APPLICABLE_OCCUPIED:
        "There is no empty slot to assess - the name is occupied.",
    claim_axes.CLAIM_UNKNOWN:
        "There is not enough evidence on this row to say anything about a slot at all.",
}

_TIER_LABEL = {
    claim_axes.CLAIM_BUY_DOMAIN: "Buy the domain",
    claim_axes.CLAIM_CLAIMABLE: "Claim a platform slot",
    claim_axes.CLAIM_EXCLUDED_PROVIDER_ID: "Excluded - provider-assigned id",
    claim_axes.CLAIM_DOCUMENTED_FALSE: "Not claimable - documented false",
    claim_axes.CLAIM_UNCONFIRMED: "Unconfirmed mechanism",
    claim_axes.CLAIM_NOT_APPLICABLE_OCCUPIED: "Not applicable - occupied",
    claim_axes.CLAIM_UNKNOWN: "Unknown",
}

_VACANCY_LABEL = {
    claim_axes.VACANT_NAME_ABSENT: "Name absent",
    claim_axes.VACANT_DANGLING_RESOURCE: "Dangling resource",
    claim_axes.VACANT_DEAD_RECORD: "Dead record",
    claim_axes.VACANT_PLATFORM_NOT_FOUND: "Platform not-found",
    claim_axes.OCCUPIED: "Occupied",
    claim_axes.UNKNOWN: "Unknown",
}


def _absence_reason(runs_dir):
    """None if `runs_dir` has at least one discoverable run; otherwise a
    caveat sentence naming which of the three distinguishable absence
    causes applies - the same three-way split funnel.py's
    `_watch_absence_reason` already uses for `watch_dir`, so "nobody
    configured this" / "the path doesn't exist yet" / "it exists but is
    empty" never collapse into one shrug."""
    if not runs_dir:
        return (
            "<b>Not configured</b> — no <code>--runs-dir</code> was given, so there is no "
            "re-judgement pipeline output for this page to read."
        )
    if not os.path.isdir(runs_dir):
        return (
            f"<b>Directory absent</b> — {_e(runs_dir)} does not exist on disk. No "
            "re-judgement run has been written at this path yet."
        )
    if not review.discover_run_dirs(runs_dir):
        return (
            f"<b>Configured but empty</b> — {_e(runs_dir)} exists and carries no run "
            "directory with a 04_verdicts.json yet."
        )
    return None


def _window_text(window):
    start, end = window
    if start is None:
        return "not recorded"
    if start == end:
        return _e(start)
    return f"{_e(start)} to {_e(end)}"


def _provenance_line_html(prov):
    seed_text = f"{prov['seed_size']:,}" if prov["seed_size"] is not None else "not recorded"
    return (
        '<p class="sub">'
        f"{prov['run_count']:,} run director{'y' if prov['run_count'] == 1 else 'ies'} loaded &middot; "
        f"captures frozen {_window_text(prov['capture_window'])} &middot; "
        f"DNS/RDAP last re-checked {_window_text(prov['recheck_window'])} &middot; "
        f"seed size {seed_text}."
        "</p>"
    )


def _ladder_table_html(ladder, label_map):
    rows = "".join(
        f"<tr><td class=\"n\">{count:,}</td><td>{_e(label_map[tier])}</td>"
        f"<td class=\"gloss\">{_e(prose)}</td></tr>"
        for tier, count, prose in ladder
    )
    return f'<table><thead><tr><th class="n">Rows</th><th>Tier</th><th>What puts a row here</th></tr></thead><tbody>{rows}</tbody></table>'


# RV27: each rendered `<details>` costs a real, if now-indexed, per-target
# evidence read plus non-trivial HTML string building - on the real 8,627-row
# union this still means one page carrying tens of megabytes of markup, a
# figure that only grows as the pipeline adds runs. So the number of rows any
# one tier renders in full is bounded; the tier's own COUNT (the heading, the
# ladder table, the legend) is never affected - only which rows get their
# five-stage evidence trail rendered is capped, and the page says so when it
# is (AC3: bounding the render must never look like the whole population).
MAX_DETAIL_ROWS_PER_TIER = 100


def _mechanism_section_html(tier, count, rows_for_tier, history_by_host):
    # RV26: each row is a native <details> - expanding it reads its own
    # five-stage evidence trail (render_target's own pipeline files, plus
    # the cross-run table), with no scripting and no server round-trip.
    shown = rows_for_tier[:MAX_DETAIL_ROWS_PER_TIER]
    rows_html = (
        "".join(_row_details_html(r, history_by_host) for r in shown)
        if shown else '<p class="gloss">No rows in this tier in the runs currently loaded.</p>'
    )
    bound_html = (
        f'<p class="caveat">Showing the first {len(shown):,} of {len(rows_for_tier):,} rows in '
        "this tier, in full - bounded to keep the page a reasonable size; the count in this "
        "section's own heading and every ladder above is exact for all of them.</p>"
        if len(rows_for_tier) > len(shown) else ""
    )
    return (
        f'<div class="card"><h3>{_e(_TIER_LABEL[tier])} &mdash; {count:,} row{"s" if count != 1 else ""}</h3>'
        f'<p class="means">{_e(claim_axes.CLAIM_TIER_PROSE[tier])}</p>'
        f'<div class="caveat">{_e(_CLAIM_MECHANISM_CAVEAT[tier])}</div>'
        f'{bound_html}'
        f'{rows_html}'
        '</div>'
    )


# --- RV26: the five-stage per-row evidence trail --------------------------
#
# Every field below is read straight off the recorded row for THIS run - no
# re-derivation, no live network call (the entire active footprint stays the
# probe + one HTTP GET per dark candidate CLAUDE.md already permits, both of
# which already ran when the pipeline wrote these files; this page opens
# nothing new).

_PROBE_FOOTPRINT_SENTENCE = (
    "One handshake attempt against the published endpoint - a single GET, "
    "never <code>tools/list</code>, never <code>tools/call</code>, no auth "
    "attempted. This page issues no request of its own; it only reads what "
    "that one attempt already recorded."
)


def _seed_stage_html(seed):
    if seed is pipeline_reader.UNKNOWN:
        return '<p class="null">UNKNOWN - no 01_seed.json for this run.</p>'
    if seed is None:
        return '<p class="null">This target has no seed row in this run.</p>'
    sources = seed.get("sources") or []
    sources_text = ", ".join(str(s) for s in sources) if sources else "none recorded"
    return f'<p class="means">Entered the census via {len(sources)} source(s): {_e(sources_text)}.</p>'


def _probe_stage_html(run_dir, target_id, host):
    captures = pipeline_reader.read_captures(run_dir, target_id)
    footprint_html = f'<p class="foot">{_PROBE_FOOTPRINT_SENTENCE}</p>'
    if captures is pipeline_reader.UNKNOWN:
        return footprint_html + '<p class="null">UNKNOWN - no 02_captures.jsonl for this run.</p>'
    host_captures = captures if host is None else [c for c in captures if c.get("host") == host]
    selected, _rank, _runner_up = _select_capture(host_captures)
    if selected is None:
        return footprint_html + '<p class="null">No capture reached far enough to select one.</p>'
    dns = selected.get("dns") or {}
    method = selected.get("http_method") or selected.get("probe_mode") or ""
    return footprint_html + (
        "<table>"
        f'<tr><td class="k">dns status</td><td>{_e(dns.get("status"))}</td></tr>'
        f'<tr><td class="k">request</td><td><code>{_e(method)} {_e(selected.get("path"))}</code></td></tr>'
        f'<tr><td class="k">http status</td><td>{_e(selected.get("http_status"))}</td></tr>'
        f'<tr><td class="k">layer reached</td><td>{_e(selected.get("layer_reached"))}</td></tr>'
        "</table>"
    )


def _classify_stage_html(state):
    if state is pipeline_reader.UNKNOWN:
        return '<p class="null">UNKNOWN - no 03_state.json for this run.</p>'
    if state is None:
        return '<p class="null">Stage 3 never classified this target.</p>'
    return (
        "<table>"
        f'<tr><td class="k">resolution_status</td><td>{_e(state.get("resolution_status"))}</td></tr>'
        f'<tr><td class="k">liveness</td><td>{_e(state.get("liveness"))}</td></tr>'
        f'<tr><td class="k">mcp_state</td><td>{_e(state.get("mcp_state"))}</td></tr>'
        "</table>"
    )


def _takeover_stage_html(classified_row):
    return (
        "<table>"
        f'<tr><td class="k">method</td><td>{_e(classified_row.get("method"))}</td></tr>'
        f'<tr><td class="k">reason</td><td>{_e(classified_row.get("reason"))}</td></tr>'
        f'<tr><td class="k">confidence</td><td>{_e(classified_row.get("confidence"))}</td></tr>'
        f'<tr><td class="k">platform</td><td>{_e(classified_row.get("platform") or "none")}</td></tr>'
        f'<tr><td class="k">rdap_status</td><td>{_e(classified_row.get("rdap_status"))}</td></tr>'
        "</table>"
    )


# The exact fields whose disagreement across runs makes a verdict "moved" -
# every field the takeover-judgement stage above renders, so "moved" can
# never mean a field the reviewer wasn't shown.
_HISTORY_FIELDS = ("resolution_status", "rdap_status", "method", "confidence", "platform")


def history_moved(entries):
    """Whether ANY of `_HISTORY_FIELDS` differs across `entries` - a single
    entry (a host seen in exactly one run) never counts as moved, since
    there is nothing to compare it against."""
    if len(entries) < 2:
        return False
    first = tuple(entries[0].get(f) for f in _HISTORY_FIELDS)
    return any(tuple(e.get(f) for f in _HISTORY_FIELDS) != first for e in entries[1:])


def _cross_run_table_html(entries):
    """AC2/AC4: one line per run this host was actually judged in, oldest
    first (run ids embed a date prefix, so lexical order is chronological -
    the same assumption `review._verdicts_by_run`'s own docstring relies on).
    A host seen in exactly one run states that plainly instead of rendering
    a single-row table that implies a stability nothing here actually
    measured."""
    if len(entries) == 1:
        return (
            f'<p class="gloss">Seen in exactly one run (<code>{_e(entries[0]["run_id"])}</code>) '
            "&mdash; no cross-run history to compare.</p>"
        )
    moved = history_moved(entries)
    note_html = (
        "<p class=\"caveat\"><b>This host’s verdict moved between runs.</b></p>"
        if moved else '<p class="gloss">Same verdict in every run this host appears in.</p>'
    )
    rows_html = "".join(
        f'<tr><td>{_e(e["run_id"])}</td><td>{_e(e.get("resolution_status"))}</td>'
        f'<td>{_e(e.get("rdap_status"))}</td><td>{_e(e.get("method"))}</td>'
        f'<td>{_e(e.get("confidence"))}</td><td>{_e(e.get("platform") or "none")}</td></tr>'
        for e in entries
    )
    return (
        note_html
        + "<table><thead><tr><th>Run</th><th>Resolution</th><th>RDAP</th>"
          "<th>Method</th><th>Confidence</th><th>Platform</th></tr></thead>"
        f"<tbody>{rows_html}</tbody></table>"
    )


def _row_evidence_html(classified_row, cross_run_html):
    run_dir = classified_row["_run_dir"]
    target_id = classified_row["target_id"]
    host = classified_row.get("host")
    seed = pipeline_reader.read_seed(run_dir, target_id)
    state = pipeline_reader.read_state(run_dir, target_id)
    stages = (
        ("1. Seed &mdash; how the name entered the census", _seed_stage_html(seed)),
        ("2. Probe &mdash; the single handshake attempt", _probe_stage_html(run_dir, target_id, host)),
        ("3. Classify &mdash; what that proved", _classify_stage_html(state)),
        ("4. Takeover judgement", _takeover_stage_html(classified_row)),
        ("5. Cross-run history", cross_run_html),
    )
    return "".join(f"<div class=\"stage\"><h4>{name}</h4>{body}</div>" for name, body in stages)


def _row_details_html(row, history_by_host):
    host = row.get("host")
    if host is None:
        entries = [row]
        cross_run_html = '<p class="gloss">No dark hostname on this row - nothing to compare across runs.</p>'
    else:
        entries = history_by_host.get(host, [row])
        cross_run_html = _cross_run_table_html(entries)
    moved_pill = (
        ' <span class="pill r">verdict moved across runs</span>'
        if host is not None and history_moved(entries) else ""
    )
    summary = (
        f'<summary><code>{_e(row["run_id"])}</code> &middot; '
        f'<code>{_e(host) if host is not None else row["target_id"]}</code> &middot; '
        f'{_e(_VACANCY_LABEL[row["vacancy"]])} &middot; {_e(row["reason_text"] or "—")}'
        f"{moved_pill}</summary>"
    )
    return f'<details class="claim-row">{summary}<div class="rowbody">{_row_evidence_html(row, cross_run_html)}</div></details>'


def _history_by_host(classified_all):
    """host -> its own classified rows across EVERY loaded run, oldest run
    first - built once, over the UNFILTERED population, so a row's own
    cross-run table stays complete even when the `run_id` filter below has
    narrowed which rows the ladders/sections count."""
    by_host = {}
    for row in classified_all:
        host = row.get("host")
        if host is not None:
            by_host.setdefault(host, []).append(row)
    for entries in by_host.values():
        entries.sort(key=lambda r: r["run_id"])
    return by_host


def render_body(runs_dir, query_string=""):
    reason = _absence_reason(runs_dir)
    if reason:
        return (
            '<h2>Claimable MCP endpoints</h2>'
            f'<div class="banner">{reason}</div>'
        )

    unfiltered_rows = review.load_verdict_rows(runs_dir)
    classified_all = classify_all(unfiltered_rows)
    history_by_host = _history_by_host(classified_all)

    known_run_ids = _known_run_ids(runs_dir)
    selected_run_id, filter_note = parse_run_id_filter(query_string, known_run_ids)

    if selected_run_id:
        rows = [r for r in unfiltered_rows if r.get("run_id") == selected_run_id]
        classified = [r for r in classified_all if r["run_id"] == selected_run_id]
    else:
        rows = unfiltered_rows
        classified = classified_all

    prov = provenance(runs_dir, rows=rows)
    total = len(classified)

    v_ladder = vacancy_ladder(classified)
    c_ladder = tier_ladder(classified)
    _assert_partition("vacancy ladder", v_ladder, total)
    _assert_partition("claimability ladder", c_ladder, total)

    vacancy_counts = claim_axes.vacancy_counts(classified)
    claim_counts = claim_axes.takeover_tier_counts(classified)
    vacant_total = total - vacancy_counts[claim_axes.OCCUPIED] - vacancy_counts[claim_axes.UNKNOWN]
    claimable_total = claim_counts[claim_axes.CLAIM_BUY_DOMAIN] + claim_counts[claim_axes.CLAIM_CLAIMABLE]

    filter_note_html = f'<p class="caveat">{_e(filter_note)}</p>' if filter_note else ""
    filter_state_html = (
        f'<p class="sub">Filtered to run <code>{_e(selected_run_id)}</code> only &mdash; every '
        "other run stays loaded for the cross-run history inside each row.</p>"
        if selected_run_id else '<p class="sub">Showing every run currently loaded.</p>'
    )

    lede = (
        '<h2>Claimable MCP endpoints</h2>'
        f'<p class="means">{total:,} verdict rows across every run currently loaded from '
        f'<code>{_e(runs_dir)}</code>. Detection-only: this page reads what stage 4 already '
        'judged and probes nothing itself - it registers, claims, purchases or provisions '
        'nothing.</p>'
        '<p class="caveat">This is a different vintage from the funnel and targets screens, '
        'which read the census DB built from <code>snapshots/</code> - an earlier, frozen '
        f'cutoff. <code>{_e(runs_dir)}</code> carries later re-judgements, so counts here '
        'will not match those pages and are not meant to.</p>'
        f'{_provenance_line_html(prov)}'
        f'{_run_filter_form_html(known_run_ids, selected_run_id)}'
        f'{filter_state_html}{filter_note_html}'
        '<div class="legend">'
        f'<span><b>{total:,}</b> judged</span>'
        f'<span><b>{vacant_total:,}</b> vacant</span>'
        f'<span><b>{vacancy_counts[claim_axes.OCCUPIED]:,}</b> occupied</span>'
        f'<span><b>{vacancy_counts[claim_axes.UNKNOWN]:,}</b> vacancy unknown</span>'
        f'<span><b>{claimable_total:,}</b> claimable &mdash; buy domain or platform slot</span>'
        '</div>'
    )

    ladder_html = (
        '<h3>The two-question ladder</h3>'
        '<p class="means">"Vacant" (is the resource actually gone) and "claimable" (could '
        'someone else take the name) are separate questions with separate evidence - a '
        'vacant slot proves a RESOURCE is absent, never that the NAME is free for anyone to '
        'take.</p>'
        '<h4>1. Is it vacant?</h4>'
        f'{_ladder_table_html(v_ladder, _VACANCY_LABEL)}'
        '<h4>2. Could someone else claim it?</h4>'
        f'{_ladder_table_html(c_ladder, _TIER_LABEL)}'
    )

    by_tier = {tier: [] for tier in claim_axes.CLAIMABILITY_TIERS}
    for row in classified:
        by_tier[row["claimability"]].append(row)
    sections_html = "".join(
        _mechanism_section_html(tier, claim_counts[tier], by_tier[tier], history_by_host)
        for tier in claim_axes.CLAIMABILITY_TIERS
    )

    return lede + ladder_html + '<h3>One section per claim mechanism</h3>' + sections_html
