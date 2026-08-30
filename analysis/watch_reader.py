"""D14: read the peer's watch/<date>.json output for the funnel's
Takeoverable rung (mockup.html #funnel, bottom stage).

The watcher (watch.py, owned by the peer session "running pipeline") writes
one dated JSON file per run: {date, names_watched, dark, sources,
takeoverable[], dark_not_takeoverable[]}. This module only reads that file
and renders it - it computes no verdict of its own. It imports `is_claim`,
stage 4's own name for "would we publish this", precisely so it cannot
drift from the judge; it derives nothing further from that, and
opens no socket. Never write inside snapshots/; this module makes no writes
at all.

The takeoverable count is a SINGLE headline number (the user's decision
against the contrary recommendation of this session and the peer). RV20
retired `provenance` as a dashboard axis (it was a lossy relabeling of the
seed's own source set - see DASHBOARD.md); a takeoverable row's actionability
is read from its SOURCE SET instead (the `sources_by_host` param below, RV19's
own per-family split, keyed by host), never a split of the headline. Coverage
(RDAP has run on N of M names) is stated beside the
count, not folded into it: `total_names` is supplied by the caller (the
union inventory's distinct hostname count lives in the census DB, which this
module has no connection to) so a fixture test never needs a live DB.

stdlib only: glob + json + os + html + re, plus this package's own
`payload` module (RV11's `coverage_figure`/`render_coverage_caveat_html` -
the one shared producer/consumer of the "Coverage first ..." sentence this
module used to build inline, independently of `funnel.py`'s identical
fallback-path copy).
"""
import glob
import html as html_lib
import json
import os
import re

from . import payload, pipeline_reader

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


def coverage_stats(run, total_names):
    """(names RDAP has actually run on, total names in the census). A dark
    row counts as checked only if it carries an `rdap_status` - some dark
    records are judged by platform fingerprint alone and never reach RDAP."""
    checked = sum(1 for r in all_dark_rows(run) if r.get("rdap_status"))
    return checked, total_names


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


_WIDE_DARK_STATUSES = {"NO_DNS", "DANGLING_CNAME", "DEAD_A_RECORD"}


def _occupied(row):
    """"Is something serving on this name?" - which post-split is already
    settled before this function is reached, and that is the point.

    D51 read `resolution_status not in _WIDE_DARK_STATUSES` as "this row no
    longer calls itself dark". That worked while resolution and vacancy were one
    axis. Post-split they are two, and a name that RESOLVES while serving
    NOTHING is the dangling-app shape - the most actionable finding there is,
    not a stale one. DNS still points at it, so claiming it WOULD intercept.
    Measured on watch/2026-08-26.json, the old predicate named two of those,
    telling the reader to discount the two best findings in the file. (It was
    not the null resolution_status doing it: spelled RESOLVES they still flag,
    and so would every future resolving-vacant row.)

    So for a post-split row this returns False, always: `is_claim` requires
    served == NOTHING, so a claimable row is a vacant row by construction and
    the caveat cannot fire. Note it is the caveat's PREMISE that is constant
    here, not merely its field - the sentence it renders asserts "something is
    still serving on it", which is the `served` axis, and stage 4 has already
    excluded every row where that is true. Driving it off resolution_status
    instead would re-merge the two axes the split separated, and would print
    "would intercept no client" over the resolving-vacant rows, the ones that
    demonstrably WOULD intercept. It is not dead code - it is the caveat correctly
    declining to render, and stage 4 now enforces at the source what D51 was
    compensating for downstream.

    Pre-split rows have no `served`. There resolution_status really was the
    fresher of the two readings, and the caveat still does its original job.

    ponytail: when the pre-split archive is gone, this whole caveat goes with
    it - same trigger as is_claim_any_shape's second branch.
    """
    verdict = row.get("verdict")
    if isinstance(verdict, dict) and "served" in verdict:
        return verdict["served"] == "APP"
    return row.get("resolution_status") not in _WIDE_DARK_STATUSES


def _overstatement_candidates(dark_rows):
    """D51: claimable rows that are nonetheless OCCUPIED - a name judged
    claimable from a stale/historic reading that something is now serving on
    (coppertruth.net is the real-world worked example, but nothing here
    names it specifically - a run with no such row renders no caveat rather
    than a stale name). Pre-split archive rows only; see _occupied.
    """
    return sorted({
        r["host"] for r in dark_rows
        # `is_claim`, not the removed `takeoverable` field - see verify_queue.
        if pipeline_reader.is_claim_any_shape(r.get("verdict")) and _occupied(r)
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
        f"judged claimable, yet something is still serving on {pronoun} — "
        f"registering {pronoun} would intercept no client. Check the "
        f"<b>Sources</b> column below to separate published names "
        f"from scanner artefacts."
    )


def _collapsed_caveat_html(summary, body_html):
    """RV06 MISLEADING-NUMBER: collapses a caveat next to the figure it
    qualifies. Mirrors funnel.py's helper of the same name and shape - not
    imported from there, since funnel.py itself imports this module and a
    reverse import would be circular; this module stays stdlib-only either
    way (glob + json + os + html + re)."""
    return f'<details class="caveat"><summary>{summary}</summary>{body_html}</details>'


def _sources_cell(sources_by_host, host):
    """RV20: what `provenance` was standing in for, reachable directly from
    the row instead of a retired filter - RV19's per-family source set for
    this host. A host missing from `sources_by_host` was never loaded into
    this census's snapshots at all (the watcher can track a name no loaded
    run ever seeded) - that is a different fact from "no sources", so it is
    named as its own reason rather than rendered as an empty cell."""
    if sources_by_host is None or host not in sources_by_host:
        return "unknown — not in this census load"
    families = sources_by_host[host]
    return ", ".join(families) if families else "unknown — not in this census load"


def _scanner_label_caveat_html(takeoverable_rows, scanner_label_hosts):
    """RV22: the open risk `provenance` was supposed to cover and never
    could (its SCANNER_PTR_LABEL branch is unreachable on every frozen
    snapshot - DASHBOARD.md's RV22 section). `scanner_label_hosts`
    (derivations.scanner_ptr_label_candidates) is a narrow, source-
    independent signal computed from each name's own seed record; it is
    evidence, not a settled classification. Stated on every takeoverable
    finding (empty when there is none to state it on), and additionally
    names any of those rows the signal actually flagged."""
    if not takeoverable_rows:
        return ""
    base = (
        " A name here can still be a scanner-attached label rather than "
        "anything anyone published, and the Sources column above cannot "
        "rule that out on its own - see DASHBOARD.md's RV22 measurement "
        "for the signal this dashboard can check and its false-positive risk."
    )
    flagged = sorted({
        r["host"] for r in takeoverable_rows
        if r.get("host") in (scanner_label_hosts or ())
    })
    if not flagged:
        return base
    named = ", ".join(f"<code>{_e(h)}</code>" for h in flagged[:-1])
    named = f"{named} and <code>{_e(flagged[-1])}</code>" if named else f"<code>{_e(flagged[-1])}</code>"
    verb = "does" if len(flagged) == 1 else "do"
    return (
        f"{base} {named} specifically {verb} carry that signal here."
    )


def render_takeoverable_stage(run, total_names, sources_by_host=None, composition_html="",
                               verdicts_fallback=None, scanner_label_hosts=None):
    """The mockup's #funnel 'Takeoverable' stage, plus a drilldown table of
    every dark record (both takeoverable and judged-not).

    RV20: this table used to carry a `provenance` filter and column - retired
    as a lossy relabeling of the seed's own source set (DASHBOARD.md). Each
    row now carries a **Sources** column instead, from `sources_by_host`
    (funnel.py's own `derivations.source_families_by_host`, since this module
    has no DB connection of its own) - the reader reaches a row's actionability
    signal directly rather than through a filter beneath the headline.
    `composition_html` (D53: the actual composition STRIP
    renders once, on the seed rung, never here - this is funnel.py's one-line
    cross-reference to it) is built and owned in funnel.py since this reader
    has no DB connection to compute a strip from.

    `verdicts_fallback` (D41) is funnel.py's own in-snapshot RDAP coverage
    (derivations.rdap_coverage_from_verdicts) - passed in, never recomputed
    here, since this module has no DB connection. When present, it is named
    alongside the watcher's own figure so a reader sees that this deployment
    has TWO sources for the coverage question and which one this rung is
    showing: the watcher's run always takes precedence when one exists.

    `scanner_label_hosts` (RV22) is funnel.py's own
    `derivations.scanner_ptr_label_candidates` - the open risk that
    `provenance`'s SCANNER_PTR_LABEL branch was meant to answer and cannot
    (it is unreachable on every frozen snapshot measured so far). Always
    stated on this rung, never folded into the headline count.
    """
    takeoverable = run.get("takeoverable", [])
    dark_rows = all_dark_rows(run)
    dark = run.get("dark", len(dark_rows))
    watched = run.get("names_watched", 0)

    checked, total = coverage_stats(run, total_names)
    coverage = payload.coverage_figure(checked, total)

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
    scanner_label_note = _scanner_label_caveat_html(takeoverable, scanner_label_hosts)
    extra_caveat_html = (
        f'{_overstatement_caveat_html(dark_rows)}{precedence_note}{scanner_label_note}'
    )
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
        f'{payload.render_coverage_caveat_html(coverage)}'
        f'{collapsed_extra}'
        '</div></div></div>'
    )

    body_rows = []
    for row in dark_rows:
        verdict = row.get("verdict") or {}
        body_rows.append(
            "<tr>"
            f'<td class="mono">{_e(row.get("host"))}</td>'
            f'<td>{_e(row.get("resolution_status"))}</td>'
            f'<td>{_e(row.get("rdap_status"))}</td>'
            f'<td>{_e(verdict.get("method"))} · {_e(verdict.get("confidence"))}</td>'
            f'<td>{_e(_sources_cell(sources_by_host, row.get("host")))}</td>'
            f'<td>{_e(checked_at_cell(row))}</td>'
            "</tr>"
        )
    table_html = (
        '<div class="watch-rows"><table><thead><tr>'
        "<th>Host</th><th>Resolution</th><th>RDAP</th><th>Verdict</th>"
        "<th>Sources</th><th>Checked</th></tr></thead><tbody>"
        + "".join(body_rows)
        + "</tbody></table></div>"
    )
    # RV29: the funnel page's own "Takeoverable" rung already answers the
    # required question (the .big count above) - this per-row drilldown of
    # every dark record is real detail, not a number the four-question
    # funnel needs visible without a click, so it collapses the same way
    # funnel.py's own "What this census found" section does.
    row_word = "dark record" if len(dark_rows) == 1 else "dark records"
    table_html = (
        f'<details><summary>{len(dark_rows):,} {row_word} — show</summary>{table_html}</details>'
    )

    return stage_html + table_html
