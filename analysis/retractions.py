"""D13/D33: retracted-verdict treatment (mockup.html #runs, third card).

A verdict retraction is a change in JUDGEMENT under IDENTICAL evidence - e.g.
`demografix.proxy` read RDAP_UNREGISTERED/high in an earlier watch run and
INCONCLUSIVE in a later one, because `rdap.lookup` stopped treating an
NXDOMAIN under an undelegated TLD as "free" (DASHBOARD.md). That is a code
fix, not a world change, and it is a SEPARATE class from D12's state-diff:
that gate asks whether a probe landed; this asks whether a verdict changed
between two point-in-time verdict computations while the record itself did
not move. The two cards never share a data source - this one never touches
the `state` table at all.

D33: computed directly from the census DB's `verdicts` table across every
loaded snapshot, not from the peer's optional watch/<date>.json sidecar
(D13's original source). The DB already carries everything a retraction
needs - rdap_status, verdict_method, verdict_confidence per snapshot - so
this card no longer renders nothing just because the peer watcher hasn't
produced a run yet. It computes no verdict of its own, and never writes
anywhere.

A retracted verdict is not deleted; both verdicts are shown side by side,
because a published-then-withdrawn verdict is itself the record. And a
naive per-host reduction across ports would silently pick one verdict when a
host's own dark rows disagree WITHIN a single snapshot (two ports of the
same name, judged differently) - `intra_snapshot_disagreements` surfaces
that case on its own, and `find_retracted_verdicts` excludes any such host
entirely rather than resolving it down to one value.

stdlib only: collections + html + sqlite3 (for the OperationalError guard
on a database written before D19's load_exclusions table existed).
"""
import collections
import html as html_lib
import sqlite3

from . import cards

_DARK_STATUSES = ("NO_DNS", "DANGLING_CNAME", "DEAD_A_RECORD")

VERDICT_ROWS_SQL = (
    "SELECT host, snapshot, rdap_status, verdict_method, verdict_confidence, checked_at "
    "FROM verdicts WHERE resolution_status IN ('NO_DNS', 'DANGLING_CNAME', 'DEAD_A_RECORD') "
    "AND host IS NOT NULL"
)


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _label(rdap_status, method, confidence):
    """`method · confidence` when a takeover method fired; otherwise the
    `rdap_status` (method=NONE's own confidence describes the NONE verdict,
    not the RDAP finding — e.g. demografix.proxy: RDAP_UNREGISTERED/high ->
    INCONCLUSIVE, not "NONE")."""
    method = method or "NONE"
    if method == "NONE":
        return rdap_status or "NONE"
    return f"{method} · {confidence}" if confidence else method


# Causes are named only for known transitions - never guessed for one we
# haven't seen, per this project's "ABSENT, never guessed" rule.
_KNOWN_CAUSES = {
    ("UNREGISTERED", "INCONCLUSIVE"): (
        "the TLD is not delegated; the lookup stopped reading NXDOMAIN as \"free\""
    ),
}
_DEFAULT_CAUSE = "same evidence, different judgement between runs — a code fix, not a world change"


def _cause(rdap_a, rdap_b):
    return _KNOWN_CAUSES.get((rdap_a, rdap_b), _DEFAULT_CAUSE)


def _signatures_by_host_snapshot(conn):
    """host -> snapshot -> {(rdap_status, method, confidence): checked_at}
    for every DISTINCT verdict signature seen for that host within that
    snapshot. Usually one entry; more than one means the host's dark
    verdict rows disagree WITHIN this single snapshot (e.g. two ports of
    the same name judged differently) - see intra_snapshot_disagreements."""
    by = collections.defaultdict(lambda: collections.defaultdict(dict))
    for host, snapshot, rdap, method, confidence, checked_at in conn.execute(VERDICT_ROWS_SQL):
        by[host][snapshot].setdefault((rdap, method, confidence), checked_at)
    return by


def intra_snapshot_disagreements(conn):
    """[{host, snapshot, signatures: [{label, checked_at}, ...]}] for every
    (host, snapshot) whose dark verdict rows disagree WITHIN that one
    snapshot. A naive per-host reduction (pick any one row) would silently
    choose one of these and could misreport the pick as a cross-snapshot
    retraction - find_retracted_verdicts excludes every host that appears
    here, for any snapshot, entirely, rather than resolving it to one
    value."""
    by = _signatures_by_host_snapshot(conn)
    out = []
    for host in sorted(by):
        for snapshot in sorted(by[host]):
            sigs = by[host][snapshot]
            if len(sigs) > 1:
                ordered = sorted(sigs.items(), key=lambda kv: _label(*kv[0]))
                out.append({
                    "host": host,
                    "snapshot": snapshot,
                    "signatures": [
                        {"label": _label(*sig), "checked_at": checked_at}
                        for sig, checked_at in ordered
                    ],
                })
    return out


def find_retracted_verdicts(conn):
    """[{host, snapshot_a, verdict_a, checked_at_a, snapshot_b, verdict_b,
    checked_at_b, cause}, ...] - one row per (host, pair of loaded
    snapshots) where that host carries exactly one verdict signature in
    EACH snapshot of the pair and the two signatures differ. A host with an
    intra-snapshot disagreement in any loaded snapshot never appears here -
    it is reported only by intra_snapshot_disagreements."""
    by = _signatures_by_host_snapshot(conn)
    retracted = []
    for host in sorted(by):
        clean = {
            snapshot: next(iter(sigs.items()))
            for snapshot, sigs in by[host].items()
            if len(sigs) == 1
        }
        snapshots = sorted(clean)
        for i in range(len(snapshots)):
            for j in range(i + 1, len(snapshots)):
                snap_a, snap_b = snapshots[i], snapshots[j]
                sig_a, checked_a = clean[snap_a]
                sig_b, checked_b = clean[snap_b]
                if sig_a == sig_b:
                    continue
                retracted.append({
                    "host": host,
                    "snapshot_a": snap_a, "verdict_a": _label(*sig_a), "checked_at_a": checked_a,
                    "snapshot_b": snap_b, "verdict_b": _label(*sig_b), "checked_at_b": checked_b,
                    "cause": _cause(sig_a[0], sig_b[0]),
                })
    return retracted


def _verdict_cell_html(pill_class, verdict, snapshot, checked_at):
    when = _e(checked_at) if checked_at else cards.run_link_html(snapshot)
    return (
        f'<td><span class="pill {pill_class}">{_e(verdict)}</span> '
        f'<span class="gloss">{cards.run_link_html(snapshot)} · {when}</span></td>'
    )


def _retracted_card_html(snapshot_a, snapshot_b, rows):
    n = len(rows)
    plural = "verdict was" if n == 1 else "verdicts were"
    rows_html = []
    for r in rows:
        rows_html.append(
            "<tr>"
            f'<td class="mono">{_e(r["host"])}</td>'
            + _verdict_cell_html("r", r["verdict_a"], r["snapshot_a"], r["checked_at_a"])
            + _verdict_cell_html("m", r["verdict_b"], r["snapshot_b"], r["checked_at_b"])
            + f'<td class="gloss">{_e(r["cause"])}</td>'
            "</tr>"
        )
    return cards.render_raw_card(
        f"<h3>{n} {plural} retracted between {cards.run_link_html(snapshot_a)} and "
        f"{cards.run_link_html(snapshot_b)} — a code fix, not a change in the world</h3>"
        '<p class="means">Identical evidence, different judgement, read directly from '
        "the census verdicts table across two loaded snapshots.</p>"
        '<table><thead><tr><th>Name</th><th>Earlier verdict</th>'
        "<th>Later verdict</th><th>Cause</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
        '<div class="caveat">Retracted findings are kept, not deleted — a verdict '
        "that was published and withdrawn is itself the record. This never "
        "appears in the state-diff table above: that gate tests whether a probe "
        "landed, not whether a rule changed.</div>"
        f"<details><summary>show the query</summary><pre>{_e(VERDICT_ROWS_SQL)}</pre></details>"
    )


def _load_exclusions(conn):
    try:
        return dict(conn.execute("SELECT snapshot, reason FROM load_exclusions").fetchall())
    except sqlite3.OperationalError:
        # A database written before D19 has no load_exclusions table -
        # that's simply zero recorded exclusions, not an error.
        return {}


def _zero_retraction_card_html(conn):
    excluded_demografix = next(
        (snap for snap in _load_exclusions(conn) if snap.startswith("2026-08-10")), None,
    )
    exclusion_note = ""
    if excluded_demografix:
        reason = _load_exclusions(conn)[excluded_demografix]
        exclusion_note = (
            f' <code>{_e(excluded_demografix)}</code> is excluded from this database '
            f'({_e(reason)}) and is the one retraction on record elsewhere — '
            "demografix.proxy, RDAP_UNREGISTERED/high &rarr; INCONCLUSIVE (DASHBOARD.md). "
            "It cannot be compared here for that reason, not because none occurred."
        )
    caveat = (
        '<div class="caveat">Retracted findings are kept, not deleted — a verdict '
        "that was published and withdrawn is itself the record. This zero means no "
        "such change was found across the loaded snapshots, never that a found one "
        f"was discarded.{exclusion_note}</div>"
    )
    return cards.render_raw_card(
        "<h3>0 verdicts retracted across the loaded snapshots</h3>"
        '<p class="means">A retraction is a change in judgement under identical '
        "evidence between two loaded snapshots — not a probe landing differently, "
        "which the state diff above already covers.</p>"
        + caveat
    )


def _disagreement_card_html(disagreements):
    n = len(disagreements)
    plural = "host" if n == 1 else "hosts"
    verb = "carries" if n == 1 else "carry"
    rows_html = "".join(
        "<tr>"
        f'<td class="mono">{_e(d["host"])}</td>'
        f'<td class="gloss">{cards.run_link_html(d["snapshot"])}</td>'
        f'<td>{" / ".join(_e(sig["label"]) for sig in d["signatures"])}</td>'
        "</tr>"
        for d in disagreements
    )
    return cards.render_raw_card(
        f"<h3>{n} {plural} {verb} disagreeing verdicts within a single snapshot</h3>"
        '<p class="means">Different ports of the same name were judged differently '
        "in the same run — a naive per-host reduction would silently pick one and "
        "could misreport it as a retraction between two runs. Excluded from the "
        "retraction table above; shown here instead.</p>"
        '<table><thead><tr><th>Name</th><th>Snapshot</th>'
        "<th>Disagreeing verdicts</th></tr></thead>"
        f"<tbody>{rows_html}</tbody></table>"
        '<div class="caveat">Only dark verdict rows are compared here — '
        "NO_DNS/DANGLING_CNAME/DEAD_A_RECORD, the same subset the retraction "
        "table above judges. A live host never reaches a takeover verdict at "
        "all, so it can't disagree here either.</div>"
        f"<details><summary>show the query</summary><pre>{_e(VERDICT_ROWS_SQL)}</pre></details>"
    )


def render_retracted_cards_html(conn):
    """The mockup's #runs retraction card(s), computed directly from the
    census DB's `verdicts` table across every loaded snapshot. Never
    returns an empty string: a database with zero cross-snapshot
    retractions still renders an honest zero, naming any excluded snapshot
    known to hold the one retraction on record elsewhere (2026-08-10 held
    demografix.proxy's) rather than going silent."""
    pairs = collections.OrderedDict()
    for row in find_retracted_verdicts(conn):
        pairs.setdefault((row["snapshot_a"], row["snapshot_b"]), []).append(row)

    if pairs:
        cards_html = [
            _retracted_card_html(snapshot_a, snapshot_b, rows)
            for (snapshot_a, snapshot_b), rows in pairs.items()
        ]
    else:
        cards_html = [_zero_retraction_card_html(conn)]

    disagreements = intra_snapshot_disagreements(conn)
    if disagreements:
        cards_html.append(_disagreement_card_html(disagreements))

    return "".join(cards_html)
