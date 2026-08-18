"""D13: retracted-verdict treatment (mockup.html #runs, third card).

A verdict retraction is a change in JUDGEMENT under IDENTICAL evidence - e.g.
`demografix.proxy` read RDAP_UNREGISTERED/high in an earlier watch run and
INCONCLUSIVE in a later one, because `rdap.lookup` stopped treating an
NXDOMAIN under an undelegated TLD as "free" (DASHBOARD.md). That is a code
fix, not a world change, and it is a SEPARATE class from D12's state-diff:
that gate asks whether a probe landed; this asks whether a verdict changed
between two watch runs while the record itself did not move. The two cards
never share a data source - this one never touches the `state` table at all.

Reads watch/<date>.json runs via D14's watch_reader - never
`darkhosts/stages/s4_takeover.py`, `watch.py`, or `platforms.json` - and
computes no verdict of its own. A retracted verdict is not deleted; both
verdicts are shown side by side, because a published-then-withdrawn verdict
is itself the record.

stdlib only: html.
"""
import html as html_lib

from . import watch_reader


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _verdict_signature(row):
    verdict = row.get("verdict") or {}
    return (row.get("rdap_status"), verdict.get("method"), verdict.get("confidence"))


def _verdict_label(row):
    """`method · confidence` when a takeover method fired; otherwise the
    `rdap_status` (method=NONE's own confidence describes the NONE verdict,
    not the RDAP finding — e.g. demografix.proxy: RDAP_UNREGISTERED/high ->
    INCONCLUSIVE, not "NONE")."""
    verdict = row.get("verdict") or {}
    method = verdict.get("method") or "NONE"
    if method == "NONE":
        return row.get("rdap_status") or "NONE"
    confidence = verdict.get("confidence")
    return f"{method} · {confidence}" if confidence else method


# Causes are named only for known transitions - never guessed for one we
# haven't seen, per this project's "ABSENT, never guessed" rule.
_KNOWN_CAUSES = {
    ("UNREGISTERED", "INCONCLUSIVE"): (
        "the TLD is not delegated; the lookup stopped reading NXDOMAIN as \"free\""
    ),
}
_DEFAULT_CAUSE = "same evidence, different judgement between runs — a code fix, not a world change"


def _cause(row_a, row_b):
    return _KNOWN_CAUSES.get((row_a.get("rdap_status"), row_b.get("rdap_status")), _DEFAULT_CAUSE)


def find_retracted_verdicts(run_a, run_b):
    """[{host, date_a, verdict_a, commit_a, date_b, verdict_b, commit_b,
    cause}, ...] for every host that appears as a dark row in BOTH runs with
    a differing verdict signature (rdap_status + method + confidence). A
    host seen in only one run, or with an unchanged verdict, is out of scope
    for this card entirely."""
    rows_a = {r["host"]: r for r in watch_reader.all_dark_rows(run_a)}
    rows_b = {r["host"]: r for r in watch_reader.all_dark_rows(run_b)}
    retracted = []
    for host in sorted(set(rows_a) & set(rows_b)):
        row_a, row_b = rows_a[host], rows_b[host]
        if _verdict_signature(row_a) == _verdict_signature(row_b):
            continue
        retracted.append({
            "host": host,
            "date_a": run_a.get("date"), "verdict_a": _verdict_label(row_a),
            "commit_a": run_a.get("code_commit"),
            "date_b": run_b.get("date"), "verdict_b": _verdict_label(row_b),
            "commit_b": run_b.get("code_commit"),
            "cause": _cause(row_a, row_b),
        })
    return retracted


def _verdict_cell_html(pill_class, verdict, date, commit):
    commit_txt = _e(commit) if commit else "ABSENT"
    return (
        f'<td><span class="pill {pill_class}">{_e(verdict)}</span> '
        f'<span class="gloss">{_e(date)} · {commit_txt}</span></td>'
    )


def render_retracted_card_html(run_a, run_b):
    retracted = find_retracted_verdicts(run_a, run_b)
    if not retracted:
        return ""
    n = len(retracted)
    plural = "verdict was" if n == 1 else "verdicts were"
    rows_html = []
    for r in retracted:
        rows_html.append(
            "<tr>"
            f'<td class="mono">{_e(r["host"])}</td>'
            + _verdict_cell_html("r", r["verdict_a"], r["date_a"], r["commit_a"])
            + _verdict_cell_html("m", r["verdict_b"], r["date_b"], r["commit_b"])
            + f'<td class="gloss">{_e(r["cause"])}</td>'
            "</tr>"
        )
    return (
        '<div class="card">'
        f"<h3>{n} {plural} retracted — a code fix, not a change in the world</h3>"
        '<p class="means">A separate class from the state diff above: identical '
        "evidence, different judgement.</p>"
        '<table><thead><tr><th>Name</th><th>Earlier verdict</th>'
        "<th>Later verdict</th><th>Cause</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
        '<div class="caveat">Retracted findings are kept, not deleted — a verdict '
        "that was published and withdrawn is itself the record. This never "
        "appears in the state-diff table above: that gate tests whether a probe "
        "landed, not whether a rule changed.</div>"
        "</div>"
    )


def render_retracted_cards_html(watch_dir):
    """One card per pair of watch runs carrying at least one retracted
    verdict, across every pair of dates found under `watch_dir`. No watch
    directory, or fewer than two runs found, renders nothing."""
    if not watch_dir:
        return ""
    dates = watch_reader.discover_dates(watch_dir)
    if len(dates) < 2:
        return ""
    loaded = [watch_reader.load_run(watch_dir, d) for d in dates]
    cards = []
    for i in range(len(loaded)):
        for j in range(i + 1, len(loaded)):
            cards.append(render_retracted_card_html(loaded[i], loaded[j]))
    return "".join(cards)
