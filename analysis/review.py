"""R03: the /review queue screen - two populations that need a human.

Stage 4 (`darkhosts/stages/s4_takeover.py`) writes one `04_verdicts.json` row
per (target_id, host) pair it judged. Two disjoint subsets of those rows need
a person: `verdict.takeoverable` (called takeoverable - must not be published
as a finding until somebody looks at the evidence) and `verdict.review`
(questions the judge deliberately refused to guess at). This module reads
every run directory under a configured `runs_dir` (same shape as a frozen
snapshot: `04_verdicts.json` at its root), builds both queues, and groups
each one by the judge's own route so a human answers one platform question
once rather than once per row.

GROUP BEFORE LISTING is the point of the screen: a hardcoded platform/queue
list would silently go stale the moment stage 4's platform mix changes, so
the group key is read off each row's own fields, never enumerated.

Read-only: every file here is opened for reading only. No decision is
written here (R07's job) and no re-derivation of the judge's branch logic is
attempted (R05's job) - this module only counts and groups what stage 4
already wrote.

stdlib only: html, json, os.
"""
import html as html_lib
import json
import os

from . import pipeline_reader

VERDICTS_FILE = pipeline_reader.VERDICTS_FILE


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def discover_run_dirs(runs_dir):
    """Every immediate subdirectory of `runs_dir` that carries a
    04_verdicts.json, sorted by name. `runs_dir` not existing (or None) is
    "zero runs configured", never an error - the same convention
    funnel.py's watch_dir absence handling already uses."""
    if not runs_dir or not os.path.isdir(runs_dir):
        return []
    out = []
    for name in sorted(os.listdir(runs_dir)):
        run_dir = os.path.join(runs_dir, name)
        if os.path.isdir(run_dir) and os.path.exists(os.path.join(run_dir, VERDICTS_FILE)):
            out.append(run_dir)
    return out


def load_verdict_rows(runs_dir):
    """Every 04_verdicts.json row across every discovered run directory,
    each tagged with the run directory it came from (`_run_dir`, used only
    to look up that run's own candidates.json for the contradictions count -
    never rendered) and the run's own id (`run_id`, rendered)."""
    rows = []
    for run_dir in discover_run_dirs(runs_dir):
        with open(os.path.join(run_dir, VERDICTS_FILE)) as f:
            data = json.load(f)
        for row in data:
            row = dict(row)
            row["run_id"] = os.path.basename(run_dir)
            row["_run_dir"] = run_dir
            rows.append(row)
    return rows


def verify_queue(rows):
    """Rows the judge called takeoverable - must not be published as a
    finding until a human has looked at the evidence."""
    return [r for r in rows if (r.get("verdict") or {}).get("takeoverable")]


def resolve_queue(rows):
    """Rows the judge flagged `review: true` - a question it deliberately
    refused to guess at."""
    return [r for r in rows if (r.get("verdict") or {}).get("review")]


def _platform_label(row):
    if row.get("host") is None:
        return "No dark name"
    platform = (row.get("verdict") or {}).get("platform")
    return platform or "No platform"


def group_key(row):
    """The judge's route, read off the verdict fields it actually wrote:
    which platform (if any) it matched, what resolution_status the name
    carried, which method it took and how confident it was. Never a lookup
    into platforms.json or any other list this repo ships - a platform this
    run introduces that no source list anywhere names must still group
    correctly."""
    verdict = row.get("verdict") or {}
    return (verdict.get("platform"), row.get("resolution_status"),
            verdict.get("method"), verdict.get("confidence"))


def group_label(row):
    return f"{_platform_label(row)} · {row.get('resolution_status')}"


def build_groups(rows):
    """Group `rows` by `group_key`, smallest group first - a 1-row group
    must be reachable without scrolling past a 533-row one. Returns a list
    of {key, label, rows, count, is_host_null}.

    `is_host_null` is true only when EVERY row in the group carries host
    None - read off the row itself, never off resolution_status or
    rdap_status, because R04: a host-NULL row's rdap_status is a hardcoded
    literal set beside a shared verdict constant, not a measurement, so it
    must never be the signal that decides how a group is presented."""
    buckets = {}
    order = []
    for row in rows:
        key = group_key(row)
        if key not in buckets:
            buckets[key] = []
            order.append(key)
        buckets[key].append(row)
    groups = [
        {"key": key, "label": group_label(buckets[key][0]),
         "rows": buckets[key], "count": len(buckets[key]),
         "is_host_null": all(r.get("host") is None for r in buckets[key])}
        for key in order
    ]
    groups.sort(key=lambda g: g["count"])
    return groups


def contradictions_stats(rows):
    """(targets carrying a non-empty contradictions list, targets where the
    candidates.json schema doesn't say - absent file or absent key, total
    unique targets checked). UNKNOWN must never be folded into either the
    numerator or a silent zero - a run predating the `contradictions` column
    is "we don't know", not "clean"."""
    seen = set()
    known = 0
    unknown = 0
    for row in rows:
        key = (row.get("_run_dir"), row.get("target_id"))
        if key in seen:
            continue
        seen.add(key)
        candidate = pipeline_reader.read_candidate(row["_run_dir"], row["target_id"])
        if candidate is pipeline_reader.UNKNOWN or candidate is None:
            unknown += 1
            continue
        contradictions = candidate.get("contradictions")
        if contradictions == pipeline_reader.UNKNOWN or not contradictions:
            if contradictions == pipeline_reader.UNKNOWN:
                unknown += 1
        else:
            known += 1
    return known, unknown, len(seen)


def _render_row_li(row):
    host = row.get("host")
    host_part = f" · <code>{_e(host)}</code>" if host is not None else ""
    return f'<li><code>{_e(row.get("target_id"))}</code>{host_part} · {_e(row.get("run_id"))}</li>'


_HOST_NULL_GROUP_BODY = (
    '<div class="q"><b>Nothing has been asked about these yet.</b> The target resolved '
    "to an address that refused every connection, and no dark hostname existed to judge "
    "&mdash; so the pipeline flagged the target for a human instead of dropping it. The "
    "status recorded here is a constant this code writes for exactly that case, never the "
    "result of a lookup, so it must not be read as a measurement. Not an adjudication "
    "queue, and not a re-lookup queue: there is nothing to re-run, because nothing was "
    "run.</div>"
    '<div class="meta"><span class="pill">unadjudicated by construction</span>'
    '<span class="pill m">host: null</span></div>'
)


def _render_group_html(group):
    if group["is_host_null"]:
        body_html = _HOST_NULL_GROUP_BODY
    else:
        rows_html = "".join(_render_row_li(r) for r in group["rows"])
        body_html = f'<ul class="grp-rows">{rows_html}</ul>'
    return (
        '<div class="grp">'
        f'<div class="hd"><span>{_e(group["label"])}</span>'
        f'<span class="n">{group["count"]}</span></div>'
        f"{body_html}"
        "</div>"
    )


def _render_queue_region(title, rows, groups, question):
    if not rows:
        groups_html = '<p class="null">Nothing in this queue right now.</p>'
    else:
        groups_html = "".join(_render_group_html(g) for g in groups)
    return (
        f'<h3>{_e(title)} · {len(rows)} rows in {len(groups)} groups</h3>'
        f'<p class="foot">{question}</p>'
        f"{groups_html}"
    )


def render_body(runs_dir):
    """The /review page body: the mockup's two-column `.cols` layout - a
    collapsible queue region on the left, an evidence panel placeholder on
    the right (R05 fills it in; nothing here re-derives a judge's verdict).
    """
    rows = load_verdict_rows(runs_dir)
    if not rows:
        run_dirs = discover_run_dirs(runs_dir)
        return (
            '<p class="null">No stage-4 verdicts found under '
            f'{_e(runs_dir)} ({len(run_dirs)} run directories discovered) - '
            "nothing to review yet.</p>"
        )

    verify_rows = verify_queue(rows)
    resolve_rows = resolve_queue(rows)
    verify_groups = build_groups(verify_rows)
    resolve_groups = build_groups(resolve_rows)
    known, unknown, total_targets = contradictions_stats(rows)

    totals_html = (
        '<div class="qtabs">'
        f'<div class="qtab"><span class="n">{len(verify_rows)}</span> verify rows'
        '<div class="foot">called takeoverable — nothing publishes until a human signs it off</div></div>'
        f'<div class="qtab"><span class="n">{len(resolve_rows)}</span> resolve rows'
        '<div class="foot">flagged <code>review: true</code></div></div>'
        f'<div class="qtab"><span class="n">{known}</span> contradiction targets'
        f'<div class="foot">of {total_targets} targets this run set carries a candidates.json for'
        f' ({unknown} unknown — no candidates.json or no contradictions column, never counted as zero)</div></div>'
        "</div>"
    )

    contradictions_caveat = ""
    if unknown:
        contradictions_caveat = (
            '<div class="caveat">'
            f'<b>{unknown} of {total_targets} targets carry no contradictions verdict at all.</b> '
            "An absent candidates.json, or a candidates row with no <code>contradictions</code> "
            "key, renders here as unknown — never folded into the clean count above.</div>"
        )

    queue_html = (
        _render_queue_region(
            "Verify queue", verify_rows, verify_groups,
            "Grouped by the judge's route. Smallest first — a 1-row group is a "
            "30-second answer and must not sit under a 533-row one.",
        )
        + _render_queue_region(
            "Resolve queue", resolve_rows, resolve_groups,
            "Questions the judge deliberately refused to guess at, grouped the same way.",
        )
    )

    evidence_html = (
        '<div class="region evidence"><div class="rh"><span class="t">Evidence</span>'
        '<span class="c">select a row from a queue</span></div>'
        '<div class="rb"><p class="null">Pick a row on the left to see its whole pipeline '
        "history, in order.</p></div></div>"
    )

    return (
        '<div class="cols">'
        '<details class="region queue" open>'
        '<summary class="rh"><span class="t">Queue</span>'
        f'<span class="c">{len(verify_rows)} verify · {len(resolve_rows)} resolve</span></summary>'
        f'<div class="rb">{totals_html}{contradictions_caveat}{queue_html}</div>'
        "</details>"
        f"{evidence_html}"
        "</div>"
    )
