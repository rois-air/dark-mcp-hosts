"""RV25: the claimable-endpoints page - RV24's two axes over every run in
`runs/`, plus the provenance line that keeps this page's vintage honest.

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

stdlib only: html, json, os.
"""
import html
import json
import os

from . import claim_axes, review
from .pipeline_reader import CAPTURES_FILE, SEED_FILE


def _e(value):
    return html.escape(str(value)) if value is not None else ""


def classify_all(rows):
    """Every row `review.load_verdict_rows` returned, tagged with both RV24
    axes and its own run_id - each row classified against the platforms.json
    THAT RUN was actually judged with (`review.resolve_run_platforms_db`),
    never a different run's copy, grouped by `_run_dir` (never target_id,
    which repeats across runs by design)."""
    by_run_dir = {}
    for row in rows:
        by_run_dir.setdefault(row["_run_dir"], []).append(row)
    out = []
    for run_dir, run_rows in by_run_dir.items():
        platforms_db, _path, _digest = review.resolve_run_platforms_db(run_dir)
        run_id = os.path.basename(run_dir)
        for classified in claim_axes.classify_rows(run_rows, platforms_db or []):
            classified = dict(classified)
            classified["run_id"] = run_id
            out.append(classified)
    return out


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
    run's 04_verdicts.json twice."""
    run_dirs = review.discover_run_dirs(runs_dir)
    if rows is None:
        rows = review.load_verdict_rows(runs_dir)
    checked = sorted(r["checked_at"] for r in rows if r.get("checked_at"))
    captured = []
    seed_total = 0
    seed_seen = False
    for run_dir in run_dirs:
        captures_path = os.path.join(run_dir, CAPTURES_FILE)
        if os.path.isfile(captures_path):
            with open(captures_path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    ts = json.loads(line).get("observed_at")
                    if ts:
                        captured.append(ts)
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


def _mechanism_section_html(tier, count, rows_for_tier):
    body_rows = "".join(
        f"<tr><td>{_e(r['run_id'])}</td><td>{_e(r['host'])}</td>"
        f"<td>{_e(_VACANCY_LABEL[r['vacancy']])}</td><td>{_e(r['reason_text'] or '—')}</td></tr>"
        for r in rows_for_tier
    )
    table_html = (
        f'<table><thead><tr><th>Run</th><th>Host</th><th>Vacancy</th><th>Reason</th></tr></thead>'
        f'<tbody>{body_rows}</tbody></table>'
        if rows_for_tier else '<p class="gloss">No rows in this tier in the runs currently loaded.</p>'
    )
    return (
        f'<div class="card"><h3>{_e(_TIER_LABEL[tier])} &mdash; {count:,} row{"s" if count != 1 else ""}</h3>'
        f'<p class="means">{_e(claim_axes.CLAIM_TIER_PROSE[tier])}</p>'
        f'<div class="caveat">{_e(_CLAIM_MECHANISM_CAVEAT[tier])}</div>'
        f'{table_html}'
        '</div>'
    )


def render_body(runs_dir):
    reason = _absence_reason(runs_dir)
    if reason:
        return (
            '<h2>Claimable MCP endpoints</h2>'
            f'<div class="banner">{reason}</div>'
        )

    rows = review.load_verdict_rows(runs_dir)
    prov = provenance(runs_dir, rows=rows)
    classified = classify_all(rows)
    total = len(classified)

    v_ladder = vacancy_ladder(classified)
    c_ladder = tier_ladder(classified)
    _assert_partition("vacancy ladder", v_ladder, total)
    _assert_partition("claimability ladder", c_ladder, total)

    vacancy_counts = claim_axes.vacancy_counts(classified)
    claim_counts = claim_axes.takeover_tier_counts(classified)
    vacant_total = total - vacancy_counts[claim_axes.OCCUPIED] - vacancy_counts[claim_axes.UNKNOWN]
    claimable_total = claim_counts[claim_axes.CLAIM_BUY_DOMAIN] + claim_counts[claim_axes.CLAIM_CLAIMABLE]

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
        _mechanism_section_html(tier, claim_counts[tier], by_tier[tier])
        for tier in claim_axes.CLAIMABILITY_TIERS
    )

    return lede + ladder_html + '<h3>One section per claim mechanism</h3>' + sections_html
