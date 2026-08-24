"""D14: read the peer's watch/<date>.json output for the funnel's
Takeoverable rung (mockup.html #funnel, bottom stage).

The watcher (watch.py, owned by the peer session "running pipeline") writes
one dated JSON file per run: {date, names_watched, dark, sources,
takeoverable[], dark_not_takeoverable[]}. This module only reads that file
and renders it - it computes no verdict, calls nothing from s4_takeover, and
opens no socket. Never write inside snapshots/; this module makes no writes
at all.

The takeoverable count is a SINGLE headline number (the user's decision
against the contrary recommendation of this session and the peer) -
provenance is a column and a filter beneath it, never a split of the
headline. Coverage (RDAP has run on N of M names) is stated beside the
count, not folded into it: `total_names` is supplied by the caller (the
union inventory's distinct hostname count lives in the census DB, which this
module has no connection to) so a fixture test never needs a live DB.

stdlib only: glob + json + os + html + re.
"""
import glob
import html as html_lib
import json
import os
import re

_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.json$")


def discover_dates(watch_dir):
    """Every watch run date found in `watch_dir`, ascending. A file whose
    name doesn't match `YYYY-MM-DD.json` is ignored rather than raising -
    the directory may carry other artefacts."""
    dates = []
    for path in glob.glob(os.path.join(watch_dir, "*.json")):
        m = _DATE_RE.match(os.path.basename(path))
        if m:
            dates.append(m.group(1))
    return sorted(dates)


def load_run(watch_dir, date=None):
    """Load one watch/<date>.json. `date=None` picks the newest available."""
    dates = discover_dates(watch_dir)
    if not dates:
        raise FileNotFoundError(f"no watch/<date>.json files found under {watch_dir}")
    date = date or dates[-1]
    if date not in dates:
        raise FileNotFoundError(f"no watch run for {date} under {watch_dir}")
    with open(os.path.join(watch_dir, f"{date}.json")) as f:
        return json.load(f)


def all_dark_rows(run):
    """takeoverable + dark_not_takeoverable together - dark_not_takeoverable
    is retained upstream so a later run can see a flip, and this reader must
    never discard it even though the funnel headline only ever shows the
    takeoverable count."""
    return run.get("takeoverable", []) + run.get("dark_not_takeoverable", [])


def checked_at_cell(row):
    """A record with no `checked_at` (the field hasn't landed upstream on
    every run yet) renders 'ABSENT' - never the file's own `date`, which
    would misrepresent an unstamped record as checked on the run date."""
    return row.get("checked_at") or "ABSENT"


def provenance_cell(row):
    return row.get("provenance") or "ABSENT"


def provenance_options(run):
    return sorted({provenance_cell(r) for r in all_dark_rows(run)})


def filter_rows_by_provenance(rows, provenance):
    if not provenance:
        return rows
    return [r for r in rows if provenance_cell(r) == provenance]


def coverage_stats(run, total_names):
    """(names RDAP has actually run on, total names in the census). A dark
    row counts as checked only if it carries an `rdap_status` - some dark
    records are judged by platform fingerprint alone and never reach RDAP."""
    checked = sum(1 for r in all_dark_rows(run) if r.get("rdap_status"))
    return checked, total_names


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


_WIDE_DARK_STATUSES = {"NO_DNS", "DANGLING_CNAME", "DEAD_A_RECORD"}


def _overstatement_candidates(dark_rows):
    """D51: verdict.takeoverable=True rows whose OWN resolution_status is
    not one of the three wide-dark reasons - a name judged takeoverable from
    a stale/historic dark reading that this row itself no longer calls dark
    (coppertruth.net is the real-world worked example, but nothing here
    names it specifically - a run with no such row renders no caveat rather
    than a stale name)."""
    return sorted({
        r["host"] for r in dark_rows
        if (r.get("verdict") or {}).get("takeoverable")
        and r.get("resolution_status") not in _WIDE_DARK_STATUSES
    })


def _overstatement_caveat_html(dark_rows):
    hosts = _overstatement_candidates(dark_rows)
    if not hosts:
        return ""
    named = ", ".join(f"<code>{_e(h)}</code>" for h in hosts[:-1])
    named = f"{named} and <code>{_e(hosts[-1])}</code>" if named else f"<code>{_e(hosts[-1])}</code>"
    verb, pronoun = ("has", "it") if len(hosts) == 1 else ("have", "they")
    plural_verb = "carries" if len(hosts) == 1 else "carry"
    return (
        f" And the count above overstates what is actionable: {named} {verb} been "
        f"judged takeoverable, yet {pronoun} {plural_verb} a resolution_status this "
        f"run does not itself call dark — registering {pronoun} would intercept no "
        f"client. Filter by <b>provenance</b> below to separate published names from "
        f"scanner artefacts."
    )


def _collapsed_caveat_html(summary, body_html):
    """RV06 MISLEADING-NUMBER: collapses a caveat next to the figure it
    qualifies. Mirrors funnel.py's helper of the same name and shape - not
    imported from there, since funnel.py itself imports this module and a
    reverse import would be circular; this module stays stdlib-only either
    way (glob + json + os + html + re)."""
    return f'<details class="caveat"><summary>{summary}</summary>{body_html}</details>'


def _validate_provenance(run, provenance):
    """D79: an unrecognised `provenance` value must say so and drop the
    filter, the same rule targets.py's `_validate_choice` already applies to
    every other enum filter - never apply it as a WHERE-equivalent that
    silently renders zero rows for what is actually a typo. Returns
    (provenance, note)."""
    if not provenance:
        return provenance, None
    options = provenance_options(run)
    if provenance in options:
        return provenance, None
    return None, f"provenance={provenance!r} isn't a known value for this run — showing all."


def render_takeoverable_stage(run, total_names, provenance=None, composition_html="",
                               verdicts_fallback=None):
    """The mockup's #funnel 'Takeoverable' stage, plus a provenance-filtered
    drilldown table of every dark record (both takeoverable and judged-not).

    `provenance` narrows the table only - the headline `.big` number and the
    coverage caveat are always computed from the full, unfiltered run, per
    the acceptance rule that provenance is a filter beneath the count, never
    a split of it. `composition_html` (D53: the actual composition STRIP
    renders once, on the seed rung, never here - this is funnel.py's one-line
    cross-reference to it) is built and owned in funnel.py since this reader
    has no DB connection to compute a strip from.

    `verdicts_fallback` (D41) is funnel.py's own in-snapshot RDAP coverage
    (derivations.rdap_coverage_from_verdicts) - passed in, never recomputed
    here, since this module has no DB connection. When present, it is named
    alongside the watcher's own figure so a reader sees that this deployment
    has TWO sources for the coverage question and which one this rung is
    showing: the watcher's run always takes precedence when one exists.
    """
    provenance, provenance_note = _validate_provenance(run, provenance)

    takeoverable = run.get("takeoverable", [])
    dark_rows = all_dark_rows(run)
    dark = run.get("dark", len(dark_rows))
    watched = run.get("names_watched", 0)

    checked, total = coverage_stats(run, total_names)
    pct = round(100 * checked / total, 1) if total else 0
    absent_pct = round(100 - pct, 1) if total else 0

    precedence_note = ""
    if verdicts_fallback is not None:
        precedence_note = (
            " The in-snapshot <code>verdicts</code> table independently carries RDAP "
            f"results for {verdicts_fallback['checked']:,} of {total:,} names too — "
            "the figure above, from the watcher's own run, takes precedence."
        )

    # RV06: the "Coverage first" sentence names this rung's OWN population
    # (EXEMPT, D51 - "coverage is the honest headline") and stays open. The
    # overstatement caveat (which of the takeoverable names are actually
    # actionable) and the cross-source precedence note (which of two RDAP
    # coverage figures to trust) are both MISLEADING-NUMBER clarifications -
    # collapsed into one <details> naming the count they qualify, nested
    # inside the same `<div class="caveat danger">` so the coverage sentence
    # still reads as one continuous statement. Same treatment funnel.py's own
    # fallback branch (`_fallback_coverage_stage_html`) gives this identical
    # prose when no watcher run exists.
    extra_caveat_html = f'{_overstatement_caveat_html(dark_rows)}{precedence_note}'
    collapsed_extra = (
        _collapsed_caveat_html(
            f"What the {len(takeoverable):,} figure above doesn't show",
            extra_caveat_html,
        )
        if extra_caveat_html else ""
    )

    stage_html = (
        '<div class="stage">'
        '<div class="lab"><div class="t">Takeoverable</div>'
        '<div class="s">read from the watcher</div></div>'
        '<div class="val">'
        f'<div class="big"><a href="/targets?takeover=takeoverable">{len(takeoverable):,}</a> '
        f'<small>of {dark:,} dark names judged · {watched:,} watched</small></div>'
        f'{composition_html}'
        '<div class="caveat danger">'
        f'<b>Coverage first: RDAP has run on {checked:,} of {total:,} names — {pct}%.</b> '
        f'For {absent_pct}% of this inventory there is no registration data at all.'
        f'{collapsed_extra}'
        '</div></div></div>'
    )
    if provenance_note:
        stage_html += f'<p class="null">{_e(provenance_note)}</p>'

    options = provenance_options(run)
    opts_html = ['<option value="">any</option>']
    for value in options:
        selected = " selected" if value == provenance else ""
        opts_html.append(f'<option value="{_e(value)}"{selected}>{_e(value)}</option>')
    filter_html = (
        '<form class="filters" method="get">'
        f'<label>Provenance<select name="provenance">{"".join(opts_html)}</select></label>'
        '<button type="submit">Apply</button></form>'
    )

    shown_rows = filter_rows_by_provenance(dark_rows, provenance)
    body_rows = []
    for row in shown_rows:
        verdict = row.get("verdict") or {}
        body_rows.append(
            "<tr>"
            f'<td class="mono">{_e(row.get("host"))}</td>'
            f'<td>{_e(row.get("resolution_status"))}</td>'
            f'<td>{_e(row.get("rdap_status"))}</td>'
            f'<td>{_e(verdict.get("method"))} · {_e(verdict.get("confidence"))}</td>'
            f'<td>{_e(provenance_cell(row))}</td>'
            f'<td>{_e(checked_at_cell(row))}</td>'
            "</tr>"
        )
    table_html = (
        '<div class="watch-rows"><table><thead><tr>'
        "<th>Host</th><th>Resolution</th><th>RDAP</th><th>Verdict</th>"
        "<th>Provenance</th><th>Checked</th></tr></thead><tbody>"
        + "".join(body_rows)
        + "</tbody></table></div>"
    )

    return stage_html + filter_html + table_html
