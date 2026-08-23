"""D12: comparability-gated cross-run diff (mockup.html #runs, second card).

A state difference between two runs has at least three causes and the raw
record distinguishes none of them (DASHBOARD.md, measured on the real
census: of 116 `NOT_MCP_UNVERIFIED -> MCP_AUTH_PROTECTED` transitions, 114
probed a *different set of paths* in the two runs). The census contains no
byte-level evidence about `s3_classify.py` at all - `provenance` holds five
per-snapshot artefact checksums (MANIFEST.json, 01_seed.json,
02_captures.jsonl, 03_state.json, 04_verdicts.json) and no source-file hash
- so D50 removed the prior claim that the classifier is unchanged across
every loaded run; what the census DOES carry is a `code_commit` per
snapshot, and those differ, so a state difference may be a classifier
change, a prober lane width change (`s2_probe.py`'s own path list has
grown across code commits, changing whether a probe *lands* at all), or
the world - this layer cannot tell which.

The gate: a target enters the CHANGED bucket only if it reached HTTP in
BOTH runs (`liveness == 'HTTP_OK'`) AND at least one probed path is common
to both. Everything else is NOT COMPARABLE, with the reason named -
`PROBE_DID_NOT_LAND` (a probe never reached HTTP in one of the two runs) or
`NO_SHARED_PATH` (both reached HTTP, but on disjoint URL sets). Both
buckets are always reported, never collapsed away, and their counts sum
exactly to the number of targets present in both runs whose `mcp_state`
differs - a target whose state is unchanged, or that exists in only one of
the two runs, is out of scope for this card entirely.

stdlib only: html + sqlite3 (via the connection given). No file I/O, no
network.
"""
import html as html_lib

from . import cards, derivations, load

PROBE_DID_NOT_LAND = "PROBE_DID_NOT_LAND"
NO_SHARED_PATH = "NO_SHARED_PATH"

_REASON_GLOSS = {
    PROBE_DID_NOT_LAND: "one run never reached HTTP; lane width changed between runs",
    NO_SHARED_PATH: "the two runs probed disjoint URL sets on the same host",
}


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _n(value):
    """Thousands-separated for a plain int/float count; escaped as-is
    otherwise - see funnel._n."""
    return f"{value:,}" if isinstance(value, (int, float)) and not isinstance(value, bool) else _e(value)


# D36: a full 40-char commit is unreadable next to the mockup's 7-char form.
_SHORT_COMMIT_LEN = 7


def _short_commit(commit):
    return commit[:_SHORT_COMMIT_LEN] if commit else "ABSENT"


# --- data -----------------------------------------------------------------

DIFF_TARGETS_SQL = (
    "SELECT a.target_id, a.host, a.port, a.mcp_state, b.mcp_state, "
    "a.liveness, b.liveness FROM state a JOIN state b ON a.target_id = b.target_id "
    "WHERE a.snapshot = ? AND b.snapshot = ? AND a.mcp_state <> b.mcp_state"
)
HTTP_PATHS_SQL = (
    "SELECT DISTINCT target_id, path FROM captures "
    "WHERE snapshot = ? AND layer_reached = 'http' AND path IS NOT NULL "
    "AND target_id IN ({placeholders})"
)


def _diff_targets_sql_for(snap_a, snap_b):
    """`DIFF_TARGETS_SQL` with `snap_a`/`snap_b` embedded as literals (D104)
    - `sql.run_sql` takes no bind parameters at all, so the byte-identical
    `?`-bearing constant rendered under every card's "show the query" was
    never runnable as shown, and named no pair when copied out of six
    different cards. Self-contained text a reader can copy and run as-is."""
    return (
        "SELECT a.target_id, a.host, a.port, a.mcp_state, b.mcp_state, "
        "a.liveness, b.liveness FROM state a JOIN state b ON a.target_id = b.target_id "
        f"WHERE a.snapshot = {derivations._sql_literal(snap_a)} "
        f"AND b.snapshot = {derivations._sql_literal(snap_b)} AND a.mcp_state <> b.mcp_state"
    )


def _diff_bucket_sql_for(snap_a, snap_b):
    """The query the non-zero diff card actually shows: grouped by the same
    three-way classification `state_diff` computes in Python (comparable /
    PROBE_DID_NOT_LAND / NO_SHARED_PATH), so the rendered rows reproduce the
    card's own bucket counts - not just the total `_diff_targets_sql_for`
    reproduces on the zero card, where there is no bucket table to match."""
    lit_a, lit_b = derivations._sql_literal(snap_a), derivations._sql_literal(snap_b)
    return (
        "SELECT CASE "
        "WHEN a.liveness <> 'HTTP_OK' OR b.liveness <> 'HTTP_OK' THEN 'PROBE_DID_NOT_LAND' "
        "WHEN NOT EXISTS (SELECT 1 FROM captures pa JOIN captures pb ON pa.path = pb.path "
        f"WHERE pa.target_id = a.target_id AND pa.snapshot = {lit_a} "
        "AND pa.layer_reached = 'http' AND pa.path IS NOT NULL "
        f"AND pb.target_id = b.target_id AND pb.snapshot = {lit_b} "
        "AND pb.layer_reached = 'http' AND pb.path IS NOT NULL) THEN 'NO_SHARED_PATH' "
        "ELSE 'CHANGED_COMPARABLE' END AS bucket, count(*) AS targets "
        "FROM state a JOIN state b ON a.target_id = b.target_id "
        f"WHERE a.snapshot = {lit_a} AND b.snapshot = {lit_b} AND a.mcp_state <> b.mcp_state "
        "GROUP BY bucket"
    )


def _http_paths_for_targets(conn, snapshot, target_ids, cache):
    """Fetch HTTP-layer capture paths for only `target_ids` on `snapshot`,
    memoising per (snapshot, target_id) in `cache` (a dict keyed by snapshot
    -> {target_id: set(paths)}) so a target_id already looked up for an
    earlier pair sharing this snapshot is never re-fetched - D32's own
    memoisation.

    D44: the old query (`WHERE snapshot = ?`, no target_id filter) read
    every HTTP-layer capture for the whole snapshot - 64,343 rows across
    four snapshots - to answer path questions about the 405 target_ids this
    card actually diffs. Bounding the query to the target_ids the diff
    result names (a subset of `idx_captures_snapshot_layer_target_path`,
    D44's own covering index) cut that to 4,779 rows / 81.9 MB, an 8.4x
    reduction, with the diff's own correctness unchanged - the path
    intersection is only ever consulted for target_ids present in the
    diff."""
    by_target = cache.setdefault(snapshot, {})
    missing = [t for t in target_ids if t not in by_target]
    if missing:
        placeholders = ",".join("?" * len(missing))
        query = HTTP_PATHS_SQL.format(placeholders=placeholders)
        found = {}
        for target_id, path in conn.execute(query, (snapshot, *missing)).fetchall():
            found.setdefault(target_id, set()).add(path)
        for target_id in missing:
            by_target[target_id] = found.get(target_id, set())
    return by_target


def state_diff(conn, snap_a, snap_b, path_cache=None):
    """{"changed": [...], "not_comparable": [...]} for every target_id whose
    `mcp_state` differs between `snap_a` and `snap_b` - each a dict with
    target_id/host/port/state_a/state_b (+`reason` on the not_comparable
    ones). The two lists' lengths always sum to the count of state-differing
    targets present in both runs; nothing else is in scope for this card.
    `path_cache` lets a caller diffing several pairs in one render share the
    per-snapshot path lookup (see `_http_paths_for_targets`); defaults to a
    fresh, call-scoped cache when diffing a single pair on its own.

    D44: only target_ids that reached HTTP in BOTH runs can ever need a path
    lookup at all (everything else is already `PROBE_DID_NOT_LAND`), so the
    path fetch is bounded to that subset of the diff result, never to the
    whole snapshot."""
    cache = path_cache if path_cache is not None else {}
    diff_rows = conn.execute(DIFF_TARGETS_SQL, (snap_a, snap_b)).fetchall()
    comparable_ids = [
        target_id for target_id, _host, _port, _sa, _sb, live_a, live_b in diff_rows
        if live_a == "HTTP_OK" and live_b == "HTTP_OK"
    ]
    paths_a = _http_paths_for_targets(conn, snap_a, comparable_ids, cache)
    paths_b = _http_paths_for_targets(conn, snap_b, comparable_ids, cache)
    changed, not_comparable = [], []
    for target_id, host, port, state_a, state_b, live_a, live_b in diff_rows:
        row = {
            "target_id": target_id, "host": host, "port": port,
            "state_a": state_a, "state_b": state_b,
        }
        if live_a != "HTTP_OK" or live_b != "HTTP_OK":
            not_comparable.append({**row, "reason": PROBE_DID_NOT_LAND})
        elif not (paths_a.get(target_id, set()) & paths_b.get(target_id, set())):
            not_comparable.append({**row, "reason": NO_SHARED_PATH})
        else:
            changed.append(row)
    return {"changed": changed, "not_comparable": not_comparable}


_SHARED_PAIRS_SQL = (
    "SELECT DISTINCT a.snapshot, b.snapshot FROM state a JOIN state b "
    "ON a.target_id = b.target_id WHERE a.snapshot < b.snapshot"
)


def snapshot_pairs_with_shared_targets(conn):
    """Every (snap_a, snap_b) pair, sorted, that shares at least one
    target_id at the `state` grain - the only pairs worth diffing at all,
    and the SAME grain D23 established everywhere else on this screen
    (list_runs/overlap_matrix/state_distribution). D45: this used to read
    `seed`, which undercounts exactly the seed-less rows `state` carries and
    `seed` does not (D40) - on the real census that gap silently dropped the
    2026-08-16/2026-08-17-delta pair from this list entirely (both of its 2
    shared targets are seed-less), so the mockup's own singled-out
    by-construction pair never got a diff card at all, zero or otherwise. A
    pair with zero shared targets (most pairs in this census - DASHBOARD.md:
    the runs are near-disjoint populations) still produces no card."""
    return sorted(conn.execute(_SHARED_PAIRS_SQL).fetchall())


CODE_COMMIT_SQL = "SELECT snapshot, value FROM provenance WHERE kind='manifest' AND key='code_commit'"


# --- rendering --------------------------------------------------------------

def _zero_diff_card_html(snap_a, snap_b):
    """D45: a pair that shares a target at the `state` grain but shows zero
    state-differing targets used to render NO card at all - indistinguishable
    from a pair never diffed. The 2026-08-16/2026-08-17-delta pair is exactly
    this case on the real census (2 shared targets, both UNREACHABLE in both
    runs) and is also the ONE pair DASHBOARD.md and the mockup single out as
    near-zero overlap BY CONSTRUCTION (the delta arm is selected to be
    precisely the names its paired web run did not have) - named here rather
    than left to read as "never compared"."""
    if load.is_web_delta_pair(snap_a, snap_b):
        reason = (
            "This pair is selected to share almost no targets by construction: "
            "the delta arm is precisely the names its paired web run did not "
            "have, so a near-zero overlap here is the expected outcome of that "
            "selection, not a gap this census failed to measure."
        )
    else:
        reason = "The targets these two runs share simply did not change mcp_state."
    return cards.render_raw_card(
        f"<h3>0 targets show a different mcp_state between "
        f"{cards.run_link_html(snap_a)} and {cards.run_link_html(snap_b)}</h3>"
        '<p class="means">A pair that shares a target is still worth naming even at '
        "zero — a missing row here would read as \"never compared\", not "
        f'"compared, found unchanged."</p><div class="caveat">{reason}</div>'
        "<details><summary>show the query</summary><pre>"
        f"{_e(_diff_targets_sql_for(snap_a, snap_b))}</pre></details>"
    )


def render_diff_card_html(conn, snap_a, snap_b, commit_a=None, commit_b=None, path_cache=None):
    diff = state_diff(conn, snap_a, snap_b, path_cache=path_cache)
    changed, not_comparable = diff["changed"], diff["not_comparable"]
    total = len(changed) + len(not_comparable)
    if total == 0:
        return _zero_diff_card_html(snap_a, snap_b)

    by_reason = {}
    for row in not_comparable:
        by_reason[row["reason"]] = by_reason.get(row["reason"], 0) + 1

    rows_html = [
        f'<tr><td><b>Changed</b> — comparable</td><td class="n">{_n(len(changed))}</td>'
        '<td class="gloss">probe reached HTTP in both runs, &ge;1 shared path</td></tr>'
    ]
    for reason in (PROBE_DID_NOT_LAND, NO_SHARED_PATH):
        n = by_reason.get(reason, 0)
        rows_html.append(
            f'<tr><td>Not comparable — <code>{_e(reason)}</code></td>'
            f'<td class="n">{_n(n)}</td><td class="gloss">{_REASON_GLOSS[reason]}</td></tr>'
        )

    commit_a_txt = _e(_short_commit(commit_a))
    commit_b_txt = _e(_short_commit(commit_b))

    return cards.render_raw_card(
        f"<h3>{_n(total)} targets show a different mcp_state between "
        f"{cards.run_link_html(snap_a)} and {cards.run_link_html(snap_b)} "
        f"— but only {_n(len(changed))} of them are comparable at all</h3>"
        '<p class="means">A difference between two runs has at least three causes and '
        "the record distinguishes none of them, so a target enters the changed table "
        "only if the probe landed in both runs and at least one probed path was common "
        "to both.</p>"
        f'<table><thead><tr><th>Bucket</th><th class="n">Targets</th><th>Why</th></tr></thead>'
        f"<tbody>{''.join(rows_html)}</tbody>"
        f'<tfoot><tr><td>Seen in both runs, state differs</td><td class="n">{_n(total)}</td><td></td></tr></tfoot>'
        "</table>"
        '<div class="caveat"><b>A state difference here is a candidate for real change, '
        "not a finding of one.</b> This census carries no byte-level evidence about "
        "<code>s3_classify.py</code> — only a <code>code_commit</code> per snapshot, and "
        f"{_e(snap_a)} ran <code>{commit_a_txt}</code> while {_e(snap_b)} ran "
        f"<code>{commit_b_txt}</code>. A difference between different commits may be a "
        "classifier change, a prober lane-width change (which changes whether a probe "
        "<em>lands</em> at all), or the world — this layer cannot tell which. Ungated, "
        "this table would publish measurement artefacts as findings.</div>"
        "<details><summary>show the query</summary><pre>"
        f"{_e(_diff_bucket_sql_for(snap_a, snap_b))}</pre></details>"
    )


def render_diff_cards_html(conn):
    """One diff card per pair of loaded snapshots that shares at least one
    target_id, in snapshot order. A pair whose diff comes up empty (no
    state-differing shared target) renders no card at all.

    One `path_cache` shared across every pair in this render (D32): a
    snapshot that appears in several pairs has its `captures` path lookup
    run once, not once per pair."""
    commits = dict(conn.execute(CODE_COMMIT_SQL).fetchall())
    path_cache = {}
    return "".join(
        render_diff_card_html(conn, a, b, commits.get(a), commits.get(b), path_cache=path_cache)
        for a, b in snapshot_pairs_with_shared_targets(conn)
    )
