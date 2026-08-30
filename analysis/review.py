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

stdlib only: hashlib, html, itertools, json, os.
"""
import hashlib
import html as html_lib
import itertools
import json
import os
from urllib.parse import urlencode

from darkhosts.capture_selection import mcp_seen as _mcp_seen, select_capture as _select_capture
from darkhosts.config import BODY_SNIPPET_MAX as _BODY_SNIPPET_MAX

from . import decisions, pipeline_reader

VERDICTS_FILE = pipeline_reader.VERDICTS_FILE
UNKNOWN = pipeline_reader.UNKNOWN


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
    """Rows the judge called claimable - must not be published as a
    finding until a human has looked at the evidence.

    Reads `is_claim`, not a `takeoverable` field: stage 4 split that boolean
    into `served` + `claimable.grade` and stopped emitting it. The old `.get`
    returned falsy for every post-split row, so this queue went silently empty
    - and an empty verify queue is indistinguishable from a clean run, which
    is why it survived. Never re-derive the expression here; drift between the
    judge and this queue is the bug the split was meant to end.
    """
    return [r for r in rows
            if pipeline_reader.is_claim_any_shape(r.get("verdict"))]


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


def group_members(rows, target_id, host):
    """Every (target_id, host) pair sharing the group `(target_id, host)`
    itself belongs to - R07's "one decision can resolve a whole group".
    Groups are only defined over the two review queues (verify/resolve);
    a row outside both is its own one-row group. Order-preserving dedupe,
    since the same pair can appear once per run directory that judged it.

    R15: host-NULL pairs are never returned here, even if a host-carrying
    row's group_key happens to coincide with one (`group_key` never looks
    at host) - a decision taken on a host-carrying row must never sweep in
    a pair nothing was ever asked about."""
    pool = verify_queue(rows) + resolve_queue(rows)
    row = next(
        (r for r in pool if r.get("target_id") == target_id and r.get("host") == host), None,
    )
    if row is None:
        return [(target_id, host)]
    key = group_key(row)
    pairs = []
    for r in pool:
        if r.get("host") is None:
            continue
        if group_key(r) == key:
            pair = (r.get("target_id"), r.get("host"))
            if pair not in pairs:
                pairs.append(pair)
    return pairs


def _verdicts_by_run(rows, target_id, host):
    """The verdict this pair carried in each run that judged it, in the
    order those runs were discovered (`load_verdict_rows` appends runs in
    `discover_run_dirs`'s sorted order) - so `order[-1]` is always the
    latest run's verdict for this pair, never a guess from a file mtime or
    a run directory's name."""
    by_run = {}
    order = []
    for r in rows:
        if r.get("target_id") == target_id and r.get("host") == host:
            run_id = r.get("run_id")
            if run_id not in by_run:
                order.append(run_id)
            by_run[run_id] = r.get("verdict")
    return by_run, order


def decision_needs_attention(decision, rows, target_id, host):
    """R09: whether one decision record (live or superseded, as returned
    by `decisions.read_history`) needs a reviewer's attention.

    A superseded decision always does - a newer decision already replaced
    it, so it is history, not the record of anything settled. A live
    decision needs attention only if the run it was recorded against no
    longer matches the target's latest verdict - recorded against a run
    that has since dropped out of `rows` entirely counts as changed too,
    since there is nothing left to confirm it against."""
    if decision.get("superseded_by") is not None:
        return True
    by_run, order = _verdicts_by_run(rows, target_id, host)
    if not order:
        return True
    if decision.get("run_id") not in by_run:
        return True
    return by_run[decision["run_id"]] != by_run[order[-1]]


def review_change_state(rows, target_id, host, db_path=None):
    """R09: is this pair new since the last review, and why. One of:

    - "never_decided" - no decision, live or superseded, has ever been
      recorded for this pair.
    - "verdict_changed" - the live decision was recorded against a
      verdict that has since changed (or whose run has since dropped out
      of the loaded runs) - stale, and must not read as settled.
    - None - decided, and the recorded decision's verdict still matches
      the pair's current one. Not new.
    """
    history = decisions.read_history(target_id, host, db_path=db_path)
    live = next((d for d in history if d.get("superseded_by") is None), None)
    if live is None:
        return "never_decided"
    if decision_needs_attention(live, rows, target_id, host):
        return "verdict_changed"
    return None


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


# --- R08: two pipeline-defect guards, both of which disable the decision ---
#
# Both surface a bug in the pipeline, not a question for a reviewer: a row
# carrying either must show it above stage 1, styled as an error, with the
# decision controls unavailable while it stands.

_CONTRADICTION_UNKNOWN_TEXT = (
    "This run's candidates.json predates the contradictions column, or "
    "carries no row for this target at all. Absence is not evidence of "
    "anything either way, and must never be shown as though it were."
)


def contradiction_state(run_dir, target_id):
    """('present', codes) when this target's own candidates.json row
    carries a non-empty contradictions list; ('unknown', None) when there
    is no candidates.json at all, no row for this target, or the row
    predates the column - `contradictions_stats` already folds all three
    into its own unknown count, and a per-target block must not disagree
    with the run-level one; ('clean', None) only when the row is present
    and explicitly carries an empty list."""
    candidate = pipeline_reader.read_candidate(run_dir, target_id)
    if candidate is UNKNOWN or candidate is None:
        return "unknown", None
    codes = candidate.get("contradictions")
    if codes == UNKNOWN:
        return "unknown", None
    if codes:
        return "present", codes
    return "clean", None


def _contradiction_block_html(state, codes):
    if state == "unknown":
        return (
            '<div class="caveat danger"><b>Contradictions: unknown for this '
            f"target.</b> {_CONTRADICTION_UNKNOWN_TEXT}</div>"
        )
    if state == "present":
        codes_html = ", ".join(f"<code>{_e(c)}</code>" for c in codes)
        return (
            '<div class="caveat danger"><b>Pipeline defect, not a review '
            f"question: {codes_html}.</b> These stage-6 codes flag claims that "
            "cannot both be true. The only correct action is a code fix, so "
            "the decision below is unavailable while this stands.</div>"
        )
    return ""


_RDAP_EXEMPT_PAIR = {"INCONCLUSIVE", "NOT_APPLICABLE"}
_DISAGREEMENT_IGNORED_FIELDS = {"target_id", "checked_at", "_run_dir", "run_id"}


def _comparable_leaves(row):
    """Every leaf field of a verdict row, flattened the same way stage 4's
    facts table renders them, with the fields that always legitimately
    differ across ports - target_id, checked_at, and the two bookkeeping
    keys this module tags each row with - stripped first, so a disagreement
    is never manufactured out of the port number itself."""
    row = {k: v for k, v in row.items() if k not in _DISAGREEMENT_IGNORED_FIELDS}
    return dict(_flatten(row))


def cross_port_diffs(row_a, row_b):
    """Every leaf field where two verdict rows for the SAME host disagree,
    outside target_id/checked_at - except the one pairing this story names:
    rdap_status INCONCLUSIVE against NOT_APPLICABLE means "never consulted"
    against "consulted and could not decide", not a genuine disagreement
    (51 registrable domains carry exactly this pair)."""
    a = _comparable_leaves(row_a)
    b = _comparable_leaves(row_b)
    diffs = []
    for key in sorted(set(a) | set(b)):
        va = a.get(key, "absent")
        vb = b.get(key, "absent")
        if va == vb:
            continue
        if key == "rdap_status" and {va, vb} == _RDAP_EXEMPT_PAIR:
            continue
        diffs.append((key, va, vb))
    return diffs


def find_cross_port_disagreements(rows, host):
    """Every pair of rows sharing `host` (a dark hostname) whose verdicts
    disagree per `cross_port_diffs` - the disagreement the pipeline's own
    contradictions guard cannot see, since it compares stage 3 against
    stage 4 within one joined row, never one port's row against another's.
    Rows are deduped by target_id first, latest occurrence winning - a
    target_id repeated because two run directories both judged it is not a
    second port."""
    if host is None:
        return []
    by_target = {}
    for row in rows:
        if row.get("host") == host:
            by_target[row.get("target_id")] = row
    members = list(by_target.values())
    out = []
    for row_a, row_b in itertools.combinations(members, 2):
        diffs = cross_port_diffs(row_a, row_b)
        if diffs:
            out.append((row_a, row_b, diffs))
    return out


def _render_port_evidence(run_dir, target_id):
    """The stage 2/3 evidence for ONE port, attributed to its own
    target_id and never merged with the other port's - "show both and
    choose neither for the reviewer"."""
    captures = pipeline_reader.read_captures(run_dir, target_id)
    state = pipeline_reader.read_state(run_dir, target_id)
    selected, _rank, _runner_up = _select_capture([] if captures is UNKNOWN else captures)
    layer = selected.get("layer_reached") if selected else "no capture reached far enough to select one"
    return (
        '<div class="port">'
        f'<code>{_e(target_id)}</code> &middot; captures: {_e(_captures_gist(captures))}'
        f", layer reached: <code>{_e(layer)}</code>"
        f" &middot; classify: {_e(_state_gist(state))}"
        "</div>"
    )


def _render_disagreement_block(disagreements):
    parts = []
    for row_a, row_b, diffs in disagreements:
        diff_rows = "".join(
            f'<tr><td class="k">{_e(k)}</td><td>{_e(va)}</td><td>{_e(vb)}</td></tr>'
            for k, va, vb in diffs
        )
        parts.append(
            '<div class="caveat danger">'
            f'<b>Cross-port disagreement between <code>{_e(row_a.get("target_id"))}</code> and '
            f'<code>{_e(row_b.get("target_id"))}</code>.</b> Each port is internally consistent '
            "and they disagree only with each other - structurally invisible to the pipeline's "
            "own contradictions guard. Name-grain judgement stays undecided while this stands, "
            "so the decision below is unavailable."
            f'<table><tr><th>field</th><th>{_e(row_a.get("target_id"))}</th>'
            f'<th>{_e(row_b.get("target_id"))}</th></tr>{diff_rows}</table>'
            + _render_port_evidence(row_a.get("_run_dir"), row_a.get("target_id"))
            + _render_port_evidence(row_b.get("_run_dir"), row_b.get("target_id"))
            + "</div>"
        )
    return "".join(parts)


def _review_link(target_id, host):
    """R13: the query string a queue row/group links to - `host` omitted
    entirely when it is None, so a host-NULL pair round-trips as an
    absent host param rather than as an empty string or the text "None"
    (both of which the GET handler would read as a real, wrong, host)."""
    params = {"target": target_id}
    if host is not None:
        params["host"] = host
    return f"/review?{urlencode(params)}"


def _render_row_li(row):
    """R29: whether THIS row carries the not-adjudicable framing is decided
    by this row's own host, never by whether every other row sharing its
    group also has a null host - a mixed group must show both treatments
    side by side in the same list."""
    host = row.get("host")
    link = _review_link(row.get("target_id"), host)
    if host is None:
        return (
            f'<li><a href="{link}"><code>{_e(row.get("target_id"))}</code></a>'
            f' · {_e(row.get("run_id"))} <span class="pill">unadjudicated by construction</span>'
            " — nothing has been asked about this pair.</li>"
        )
    return (
        f'<li><a href="{link}"><code>{_e(row.get("target_id"))}</code>'
        f' · <code>{_e(host)}</code></a>'
        f' · {_e(row.get("run_id"))}</li>'
    )


_HOST_NULL_EVIDENCE_BODY = (
    '<div class="deck"><div class="rh"><span class="t">Decision</span></div>'
    '<div class="dec"><div class="q"><b>Nothing has been asked about this pair.</b> The '
    "target resolved to an address that refused every connection, and no dark hostname "
    "existed to judge &mdash; so the pipeline flagged it for a human instead of dropping "
    "it. There is no question posed here, so no control is rendered that could record a "
    "decision against it.</div></div></div>"
)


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
    # R13: the header is navigable to a representative member (the
    # group's first row) so a queue with no per-row list (host-NULL
    # groups) is still reachable by clicking, not only by hand-typing a
    # query string.
    representative = group["rows"][0]
    header_link = _review_link(representative.get("target_id"), representative.get("host"))
    if group["is_host_null"]:
        body_html = _HOST_NULL_GROUP_BODY
    else:
        rows_html = "".join(_render_row_li(r) for r in group["rows"])
        body_html = f'<ul class="grp-rows">{rows_html}</ul>'
    return (
        '<div class="grp">'
        f'<div class="hd"><a href="{header_link}"><span>{_e(group["label"])}</span></a>'
        f'<span class="n">{group["count"]}</span></div>'
        f"{body_html}"
        "</div>"
    )


def _render_queue_region(title, rows, groups, question, count_html=None):
    if not rows:
        groups_html = '<p class="null">Nothing in this queue right now.</p>'
    else:
        groups_html = "".join(_render_group_html(g) for g in groups)
    if count_html is None:
        count_html = f"{len(rows)} rows in {len(groups)} groups"
    return (
        f'<h3>{_e(title)} · {count_html}</h3>'
        f'<p class="foot">{question}</p>'
        f"{groups_html}"
    )


_DECISION_VERDICTS = ("confirmed", "rejected", "unknown")
_DECISION_LABELS = {"confirmed": "Confirmed", "rejected": "Rejected", "unknown": "Still unknown"}
# Never interpolate the actual reviewer value here - CLAUDE.md's contact
# guard exists precisely to keep a personal/team address out of a rendered
# page, and this phrase is the one this module is allowed to print instead.
_CONFIGURED_CONTACT_PHRASE = "the operator&#8217;s configured contact"


def _reviewer_attribution_html(reviewer):
    """R27: the attribution comes from the stored row, never a fixed
    sentence. A null stored reviewer (no contact was configured when the
    decision was written) says so plainly rather than naming anyone. A
    real reviewer is identified by a fingerprint of the stored value, not
    the value itself - CLAUDE.md's contact guard forbids the address from
    ever reaching the rendered page, but two different stored reviewers
    must still render differently so an audit can tell them apart."""
    if not reviewer:
        return "the reviewer was not recorded"
    fingerprint = hashlib.sha256(reviewer.encode("utf-8")).hexdigest()[:8]
    return f"reviewer {_e(fingerprint)}"


def _recorded_decision_html(existing):
    if existing is None:
        return ""
    reason_html = f' Reason: {_e(existing["reason"])}' if existing.get("reason") else ""
    return (
        '<div class="caveat"><b>Recorded decision: '
        f'{_e(existing["verdict"])}</b>, recorded by {_reviewer_attribution_html(existing.get("reviewer"))} at '
        f'{_e(existing["ts"])}.{reason_html}</div>'
    )


def _decision_bar_html(target_id, host, group_pairs, disabled_reason=None):
    """R07: the decision deck - three equal, unselected decision controls,
    an equally unselected scope choice when this target belongs to a group
    of more than one, and a reason field that is mandatory on reject
    (enforced server-side in server.py; the textarea here has no default
    text of its own). No control here carries `checked` - a preselected
    control is a decision the human did not make.

    R08: every control carries `disabled` while `disabled_reason` is set -
    a contradiction or a cross-port disagreement stands above, and the
    only correct action is a code fix, not a human's guess."""
    host_input = f'<input type="hidden" name="host" value="{_e(host)}">' if host is not None else ""
    disabled_attr = " disabled" if disabled_reason else ""
    # R24: `required` on every radio in the group makes the browser refuse
    # a submit with none checked - a native constraint, not a replacement
    # for the server-side `decisions.VALID_VERDICTS` check. The reason
    # field's own mandatory-on-reject rule stays server-side only
    # (decisions.write_decision) since it depends on which decision is
    # picked; the onchange keeps the browser's own validation UI honest
    # about that same rule rather than leaving it silently unenforced.
    decision_html = "".join(
        f'<label><input type="radio" name="decision" value="{v}"{disabled_attr} required '
        f"onchange=\"document.getElementById('reason-field').required = (this.value === 'rejected')\">"
        f" {_e(_DECISION_LABELS[v])}</label>"
        for v in _DECISION_VERDICTS
    )
    scope_html = ""
    if len(group_pairs) > 1:
        scope_html = (
            '<div class="scope">'
            f'<label><input type="radio" name="scope" value="single"{disabled_attr}> just this row</label>'
            f'<label><input type="radio" name="scope" value="group"{disabled_attr}> the whole group ({len(group_pairs)})</label>'
            "</div>"
        )
    unavailable_html = (
        f'<p class="foot"><b>Decision unavailable while a {_e(disabled_reason)} stands above.</b></p>'
        if disabled_reason else ""
    )
    return (
        '<div class="deck"><div class="rh"><span class="t">Decision</span>'
        '<span class="c">no default &middot; no auto-advance &middot; undecided until a human '
        "says otherwise</span></div>"
        '<div class="dec"><form method="post" action="/review">'
        f'<input type="hidden" name="target_id" value="{_e(target_id)}">{host_input}'
        f"{unavailable_html}"
        f'<div class="opts">{decision_html}</div>'
        f"{scope_html}"
        f'<textarea id="reason-field" name="reason"{disabled_attr} placeholder="Reason. Mandatory on reject '
        '&mdash; this text is what becomes a platforms.json fix or a code change."></textarea>'
        f'<div class="foot">recorded as <b>{_CONFIGURED_CONTACT_PHRASE}</b> &middot; keyed on '
        "<code>(target_id, host)</code> &middot; survives a re-run</div>"
        f'<button class="btn save" type="submit"{disabled_attr}>Save decision</button>'
        "</form></div></div>"
    )


def _recheck_control_html(target_id, host, outcome=None):
    """R10: the console's one permitted outbound action - a single form
    whose one submit button issues exactly one live GET to `host`,
    server-side (`server._handle_recheck_post`), never on render. Labelled
    as live AT THE CONTROL, before it is pressed - not after. `outcome`,
    when given, is the ephemeral result of the POST that produced this
    render (never persisted - a re-check is a look, not a decision)."""
    outcome_html = ""
    if outcome is not None:
        if outcome.get("error"):
            outcome_html = f'<p class="caveat"><b>Live re-check failed:</b> {_e(outcome["error"])}</p>'
        else:
            outcome_html = (
                f'<p class="caveat"><b>Live re-check</b> at {_e(outcome["checked_at"])}: GET '
                f'{_e(outcome["url"])} returned HTTP {_e(outcome["status_code"])}.</p>'
            )
    return (
        '<div class="recheck"><form method="post" action="/review">'
        f'<input type="hidden" name="target_id" value="{_e(target_id)}">'
        f'<input type="hidden" name="host" value="{_e(host)}">'
        '<input type="hidden" name="action" value="recheck">'
        '<button class="btn" type="submit">Issue one live GET to this host now</button>'
        "</form>"
        f"{outcome_html}</div>"
    )


def _render_evidence_region(rows, selected, decisions_db_path=None, recheck_outcome=None):
    """The mockup's right-hand `Evidence` region: a placeholder until a row
    is selected, and the six-stage panel (`render_target_panel`) once one
    is. Returns `(evidence_html, deck_html)` - R11: the decision deck (R07)
    is NOT part of this region's markup. It is a full-width plane lifted
    out of both the evidence region and the two-column grid entirely, so
    `render_body` places it as their sibling rather than nesting it here;
    a decision is not part of the evidence and must never read as though
    it shares evidence's column. `selected` is a (target_id, host) pair,
    read off the query string by the server - `rows` (already tagged with
    `_run_dir`) is how the region finds which run directory that pair came
    from without a second directory scan, and how the deck finds the
    pair's group."""
    if selected is None:
        return (
            '<div class="region evidence"><div class="rh"><span class="t">Evidence</span>'
            '<span class="c">select a row from a queue</span></div>'
            '<div class="rb"><p class="null">Pick a row on the left to see its whole pipeline '
            "history, in order.</p></div></div>",
            "",
        )
    target_id, host = selected
    match = next(
        (r for r in rows if r.get("target_id") == target_id and r.get("host") == host), None,
    )
    if match is None:
        panel_html = (
            f'<p class="null">No verdict row for <code>{_e(target_id)}</code>'
            f' / <code>{_e(host)}</code> in this run set.</p>'
        )
        deck_html = ""
    else:
        contradiction_state_, contradiction_codes = contradiction_state(match["_run_dir"], target_id)
        contradiction_html = _contradiction_block_html(contradiction_state_, contradiction_codes)
        disagreements = find_cross_port_disagreements(rows, host)
        disagreement_html = _render_disagreement_block(disagreements)

        panel_html = contradiction_html + disagreement_html + render_target_panel(match["_run_dir"], target_id, host)

        if host is None:
            # R15: nothing was asked about a host-NULL pair - no decision
            # control, no scope control, and no group scope can ever sweep
            # one of these into a decision taken on a host-carrying row.
            deck_html = _HOST_NULL_EVIDENCE_BODY
        else:
            decision_disabled_reason = None
            if contradiction_state_ == "present":
                decision_disabled_reason = "pipeline contradiction"
            elif disagreements:
                decision_disabled_reason = "cross-port disagreement"

            existing = decisions.read_decision(target_id, host, db_path=decisions_db_path)
            group_pairs = group_members(rows, target_id, host)
            # The recheck control and the recorded-decision note stay inside
            # the evidence panel - both are facts about this evidence, not
            # the decision control itself (R11 only lifts the decision bar).
            panel_html += _recheck_control_html(target_id, host, recheck_outcome)
            panel_html += _recorded_decision_html(existing)
            deck_html = _decision_bar_html(target_id, host, group_pairs, disabled_reason=decision_disabled_reason)
    evidence_html = (
        '<div class="region evidence"><div class="rh"><span class="t">Evidence</span>'
        f'<span class="c"><code>{_e(target_id)}</code></span></div>'
        f'<div class="rb">{panel_html}</div></div>'
    )
    return evidence_html, deck_html


def render_body(runs_dir, selected=None, decisions_db_path=None, recheck_outcome=None):
    """The /review page body: the mockup's two-column `.cols` layout - a
    collapsible queue region on the left, an evidence panel on the right
    that renders `render_target_panel` for `selected` (a (target_id, host)
    pair) once a row is picked, and a placeholder before that. R11: the
    decision deck (R07) is rendered as a full-width plane AFTER `.cols`
    closes - a sibling of the two-column grid, never its descendant nor
    the evidence region's, because a decision is not part of the evidence.
    `recheck_outcome` (R10) is the ephemeral result of a live re-check POST
    that produced this render, shown once and never persisted - the next
    GET of this same target renders none.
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

    # R20: stage 4 writes a host-grain row for every dark name it judged and a
    # target-grain row (host=None) only for a DEAD_A_RECORD target with no
    # dark name to judge. verify_queue's rows are always host-grain - a
    # host-None row's verdict is always _REVIEW_VERDICT, never takeoverable -
    # but resolve_queue mixes both, so it is reported as two counts, never
    # summed into one that hides which grain each part came from.
    resolve_host_rows = [r for r in resolve_rows if r.get("host") is not None]
    resolve_target_rows = [r for r in resolve_rows if r.get("host") is None]

    totals_html = (
        '<div class="qtabs">'
        f'<div class="qtab"><span class="n">{len(verify_rows)}</span> host-grain verify rows'
        '<div class="foot">called takeoverable — nothing publishes until a human signs it off</div></div>'
        f'<div class="qtab"><span class="n">{len(resolve_host_rows)}</span> host-grain resolve rows'
        f' &middot; <span class="n">{len(resolve_target_rows)}</span> target-grain resolve rows'
        '<div class="foot">flagged <code>review: true</code></div></div>'
        f'<div class="qtab"><span class="n">{known}</span> target-grain contradiction targets'
        f'<div class="foot">of {total_targets} targets carrying a stage-4 verdict'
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
            count_html=f"{len(verify_rows)} host-grain rows in {len(verify_groups)} groups",
        )
        + _render_queue_region(
            "Resolve queue", resolve_rows, resolve_groups,
            "Questions the judge deliberately refused to guess at, grouped the same way.",
            count_html=(
                f"{len(resolve_host_rows)} host-grain &middot; "
                f"{len(resolve_target_rows)} target-grain rows in {len(resolve_groups)} groups"
            ),
        )
    )

    evidence_html, deck_html = _render_evidence_region(rows, selected, decisions_db_path, recheck_outcome)

    return (
        '<div class="cols">'
        '<details class="region queue" open>'
        '<summary class="rh"><span class="t">Queue</span>'
        f'<span class="c">{len(verify_rows)} host-grain verify &middot; '
        f'{len(resolve_host_rows)} host-grain resolve &middot; '
        f'{len(resolve_target_rows)} target-grain resolve</span></summary>'
        f'<div class="rb">{totals_html}{contradictions_caveat}{queue_html}</div>'
        "</details>"
        f"{evidence_html}"
        "</div>"
        f"{deck_html}"
    )


# --- R05: the target panel - six stages, in pipeline order -----------------
#
# Two of stage 4's inputs are never written to 04_verdicts.json: which
# capture the judge would point a human at, and whether ANY capture for this
# host ever showed an MCP handshake (a single true there outranks a platform
# fingerprint outright). Both are IMPORTED from stage 4's own rule
# (darkhosts.capture_selection.select_capture / mcp_seen, re-exported as
# darkhosts.stages.s4_takeover.select_capture / mcp_seen) rather than
# re-implemented here, so the console's pick can never drift from the rule
# stage 4's own confirmation lane (always a GET to a host's root path) is
# faithful to. The judge's actual if/elif branch is NOT re-derivable from
# what stage 4 persists, and is not shown; inventing one would be worse than
# leaving it out.

_DERIVED_LABEL = '<span class="pill g">derived by the console, not emitted by stage 4</span>'
_RANK_CRITERIA = ("usable status", "GET", "root path")


def _rank_label(rank):
    if rank is None:
        return "n/a"
    matched = [criterion for criterion, satisfied in zip(_RANK_CRITERIA, rank) if satisfied]
    return ", ".join(matched) if matched else "none of usable status/GET/root path"


_BRANCH_ABSENCE_NOTE = (
    "<p class=\"foot\">The judge's branch is not recorded by stage 4 - which "
    "if/elif path in <code>_build_verdict_for_host</code> produced this "
    "verdict is never written to <code>04_verdicts.json</code>, so none is "
    "shown here. Inventing one would be worse than leaving it out.</p>"
)


def _flatten(value, prefix=""):
    """A dict, arbitrarily nested, to a flat list of (label, value) pairs -
    verdict.method, mechanism: tenant_slot - so every stage can be
    rendered by the same generic table without a hardcoded field list per
    stage that would silently go stale the moment a pipeline stage grows a
    field."""
    pairs = []
    for key, val in value.items():
        label = f"{prefix}{key}"
        if isinstance(val, dict):
            pairs.extend(_flatten(val, prefix=f"{label}: "))
        elif isinstance(val, list):
            pairs.append((label, ", ".join(str(v) for v in val) if val else "none"))
        else:
            pairs.append((label, val))
    return pairs


def _kv_table(pairs):
    rows = "".join(
        f'<tr><td class="k">{_e(k)}</td><td>{_e(v) if v is not None else "none"}</td></tr>'
        for k, v in pairs
    )
    return f"<table>{rows}</table>"


def _stage_dict_html(value, empty_message):
    if value is UNKNOWN:
        return '<p class="null">UNKNOWN - no file for this stage in this run.</p>'
    if value is None:
        return f'<p class="null">{_e(empty_message)}</p>'
    return _kv_table(_flatten(value))


_DERIVED_STAGE3_LABEL = (
    '<span class="pill g">derived from stage 2 captures - not a 03_state.json field</span>'
)


def _render_classify_stage(state, captures):
    if state is UNKNOWN:
        return '<p class="null">UNKNOWN - no 03_state.json for this run.</p>'
    if state is None:
        return '<p class="null">Stage 3 never classified this target.</p>'
    html = _kv_table(_flatten(state))
    host = state.get("host")
    dns = None
    if host is not None and captures is not UNKNOWN:
        for host_seen, dns_seen in _host_dns_pairs(captures):
            if host_seen == host:
                dns = dns_seen
                break
    if dns is not None:
        html += (
            f"<h4>CNAME chain and final status {_DERIVED_STAGE3_LABEL}</h4>"
            "<table>"
            f'<tr><td class="k">final status</td><td>{_e(dns.get("status"))}</td></tr>'
            f'<tr><td class="k">cname chain</td><td>{_e(_cname_chain_text(dns))}</td></tr>'
            "</table>"
        )
    return html


def _is_truncated(body):
    """Whether the pipeline's own BODY_SNIPPET_MAX cap (config.py) is the
    reason this body ends where it does - the judge in s4_takeover.py only
    ever saw the snippet, so a reviewer must know when they are looking at
    the whole response and when they are looking at a slice of one."""
    return len(body or "") >= _BODY_SNIPPET_MAX


def _truncated_pill(body):
    return ' <span class="pill g">truncated by the pipeline</span>' if _is_truncated(body) else ""


def _recognize_body_shape(body):
    """Names the shape a response body probably came from, and nothing
    more - recognising Express or FastAPI is not a takeover verdict, it is
    an application answering. Returns None when the bytes carry no
    attributable shape at all; the caller renders that as its own finding
    ("the evidence does not decide"), never as this function failing."""
    text = (body or "").strip()
    if not text:
        return None
    if text.startswith("Cannot GET") or text.startswith("Cannot POST"):
        return "Express"
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        return "FastAPI" if "detail" in parsed else "an application, framework unnamed"
    lowered = text.lower()
    if "nginx" in lowered:
        return "nginx"
    if "openapi" in lowered or "swagger" in lowered:
        return "a custom application"
    return None


_NO_ATTRIBUTION_TEXT = (
    "The evidence does not decide. No attribution is possible from these bytes - this is "
    "one of the rows genuinely left for a human."
)


def _discriminating_body_html(selected_capture):
    """R06/R21: shown for a target whose group verdict the body actually
    decided - either no platform matched at all (nothing else decided
    either) or the matched platform's own confirmation route IS a body
    fingerprint - so it is shown here - first, above stage 1, never behind
    a disclosure. Names the shape it recognises and then stops: recognising
    a framework is not a takeover verdict, and the card must never read as
    one."""
    body = (selected_capture or {}).get("body_snippet") or ""
    if not body:
        return ""
    shape = _recognize_body_shape(body)
    if shape:
        read_html = (
            f'<p class="foot">The console recognises this shape as {_e(shape)} and stops '
            "there - recognising a framework is not a takeover verdict, and it does not "
            "prove the slot is unclaimable.</p>"
        )
    else:
        read_html = f'<p class="foot">{_e(_NO_ATTRIBUTION_TEXT)}</p>'
    return (
        '<div class="card discriminating">'
        '<h3>Discriminating evidence - the answer is in these bytes</h3>'
        f'<h4>body_snippet{_truncated_pill(body)}</h4>'
        f'<pre>{_e(body)}</pre>'
        f"{read_html}"
        "</div>"
    )


def _cname_chain_text(dns):
    chain = dns.get("cname_chain") or []
    return " -> ".join(chain) if chain else "none"


def _addr_text(dns, key):
    addrs = dns.get(key) or []
    return ", ".join(addrs) if addrs else "none"


def _host_dns_pairs(captures):
    """One representative dns dict per host, in first-seen order - every
    capture for a host carries the same dns dict (s2_probe.py resolves a
    host once and reuses it), so rendering one block per capture would only
    repeat the identical chain once per path probed."""
    seen = set()
    pairs = []
    for c in captures:
        host = c.get("host")
        dns = c.get("dns")
        if host in seen or dns is None:
            continue
        seen.add(host)
        pairs.append((host, dns))
    return pairs


def _capture_label(capture):
    """R23: what was actually sent, whichever of the two split fields the
    capture carries - a real HTTP verb, or the probe ladder's own sentinel.
    Never both are populated on one capture."""
    return capture.get("http_method") or capture.get("probe_mode") or ""


def _dns_blocks_html(captures):
    pairs = _host_dns_pairs(captures)
    if not pairs:
        return ""
    return "".join(
        '<div class="dns">'
        f'<h4>DNS - <code>{_e(host)}</code></h4>'
        "<table>"
        f'<tr><td class="k">status</td><td>{_e(dns.get("status"))}</td></tr>'
        f'<tr><td class="k">cname chain</td><td>{_e(_cname_chain_text(dns))}</td></tr>'
        f'<tr><td class="k">a</td><td>{_e(_addr_text(dns, "a"))}</td></tr>'
        f'<tr><td class="k">aaaa</td><td>{_e(_addr_text(dns, "aaaa"))}</td></tr>'
        "</table></div>"
        for host, dns in pairs
    )


def _render_captures_stage(captures):
    if captures is UNKNOWN:
        return '<p class="null">UNKNOWN - no 02_captures.jsonl for this run.</p>'
    if not captures:
        return '<p class="null">No captures recorded for this host.</p>'
    dns_html = _dns_blocks_html(captures)
    summary_rows = "".join(
        f'<tr><td><code>{_e(c.get("http_method"))}</code></td>'
        f'<td><code>{_e(c.get("probe_mode"))}</code></td>'
        f'<td><code>{_e(c.get("host"))}{_e(c.get("path"))}</code></td>'
        f'<td><code>{_e(c.get("http_status"))}</code></td>'
        f'<td><code>{_e(c.get("layer_reached"))}</code></td>'
        f'<td>{_e(c.get("observed_at"))}</td></tr>'
        for c in captures
    )
    table = (
        "<table><tr><th>verb</th><th>ladder mode</th><th>host/path</th><th>status</th>"
        f"<th>layer</th><th>observed</th></tr>{summary_rows}</table>"
    )
    detail_blocks = "".join(
        "<details><summary>capture - "
        f'<code>{_e(_capture_label(c))} {_e(c.get("path"))}</code> to '
        f'<code>{_e(c.get("http_status"))}</code></summary>'
        f'<pre>{_e(json.dumps(c.get("headers") or {}, sort_keys=True))}</pre>'
        f'<h4>body_snippet{_truncated_pill(c.get("body_snippet") or "")}</h4>'
        f'<pre>{_e(c.get("body_snippet") or "")}</pre>'
        "</details>"
        for c in captures
    )
    return dns_html + table + detail_blocks


_RUN_PLATFORMS_FILE = "platforms.json"


def resolve_run_platforms_db(run_dir):
    """R17: the platforms.json a RUN was actually judged with - read from a
    copy living beside that run's own data (`<run_dir>/platforms.json`),
    NEVER this package's own copy, which can and does diverge from what
    stage 4 saw (finding F01: the judging copy carried 74 entries including
    the tenant-slot mechanism fields and a body fingerprint for the
    platform behind the largest resolve group; this worktree's copy carries
    73 and lacks that fingerprint, which turns a "never tried" row into a
    false "tried and did not match").

    Returns (entries, path, sha256_hex) when a run-associated copy exists
    and parses as a JSON list; (None, None, None) when it does not - the
    UNIDENTIFIED case the panel must state plainly rather than silently
    substituting a file this run was never judged with."""
    if not run_dir:
        return None, None, None
    path = os.path.join(run_dir, _RUN_PLATFORMS_FILE)
    if not os.path.isfile(path):
        return None, None, None
    with open(path, "rb") as f:
        raw = f.read()
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return None, None, None
    if not isinstance(entries, list):
        return None, None, None
    return entries, path, hashlib.sha256(raw).hexdigest()


def _platforms_db_provenance_html(path, digest):
    if path is None:
        return (
            '<p class="foot">platforms.json in force: <b>unidentified</b> - no copy was '
            "found beside this run's own data, so no platform row is rendered rather than "
            "one read from a file this run was never judged with.</p>"
        )
    return (
        f'<p class="foot">platforms.json in force: <code>{_e(path)}</code>'
        f' (sha256 <code>{_e(digest)}</code>)</p>'
    )


def _platform_row(platform_name, platforms_db):
    if not platform_name or platforms_db is None:
        return None
    for entry in platforms_db:
        if entry.get("platform") == platform_name:
            return entry
    return None


def _render_platform_fields(entry, selected_capture):
    """Every field the matched platforms.json row carries, generically -
    never a hardcoded list of field names, so a richer schema (a zone, a
    mechanism map, a body_confirms_tenant_slot flag, a host-shape
    exception) renders exactly as it comes, without this module needing to
    change first. body_fingerprint gets one extra computed column: whether
    it actually matched the capture the console selected above."""
    pairs = []
    for key, value in entry.items():
        if key == "platform":
            continue
        if key == "body_fingerprint":
            body = (selected_capture or {}).get("body_snippet") or ""
            if value:
                matched = "matched" if value in body else "not matched"
                pairs.append((key, f"{value} - {matched}"))
            else:
                pairs.append((key, "none"))
            continue
        if isinstance(value, dict):
            for subkey, subvalue in value.items():
                pairs.append((f"{key}: {subkey}", subvalue))
        elif isinstance(value, list):
            pairs.append((key, ", ".join(str(v) for v in value) if value else "none"))
        else:
            pairs.append((key, value))
    return pairs


def _other_verdict_hosts_html(other_hosts):
    """R28: this target owns more than one 04_verdicts.json row - the panel
    picks one by the host under review, but the existence of the rest must
    stay visible rather than being silently dropped."""
    if not other_hosts:
        return ""
    hosts_desc = ", ".join(f"<code>{_e(h)}</code>" for h in other_hosts)
    return (
        '<p class="foot">This target also owns a separate verdict row for '
        f"other host(s): {hosts_desc} - not shown in this stage, select that "
        "host to view it.</p>"
    )


def _stage4_html(verdict_row, captures, platforms_db, platforms_db_path=None,
                  platforms_db_digest=None, show_provenance=False, other_hosts=()):
    other_hosts_html = _other_verdict_hosts_html(other_hosts)
    if verdict_row is UNKNOWN:
        return other_hosts_html + '<p class="null">UNKNOWN - no 04_verdicts.json for this run.</p>'
    if verdict_row is None:
        return other_hosts_html + '<p class="null">Stage 4 never judged this (target, host) pair.</p>'

    facts_html = _kv_table(_flatten(verdict_row))

    selected, rank, runner_up = _select_capture(captures)
    seen = _mcp_seen(captures)
    selected_desc = (
        f'<code>{_e(_capture_label(selected))} {_e(selected.get("path"))}</code> '
        f'-&gt; <code>{_e(selected.get("http_status"))}</code>'
    ) if selected else "no capture reached far enough to select one"
    runner_up_desc = (
        f'<code>{_e(_capture_label(runner_up))} {_e(runner_up.get("path"))}</code> '
        f'-&gt; <code>{_e(runner_up.get("http_status"))}</code>'
    ) if runner_up else "none - no other capture for this host to rank against"

    inputs_html = (
        "<h3>The judge's inputs</h3>"
        + _BRANCH_ABSENCE_NOTE
        + "<table>"
        f'<tr><td class="k">capture selected</td><td>{selected_desc} {_DERIVED_LABEL}</td></tr>'
        f'<tr><td class="k">selection rank (it beat the runner-up on)</td>'
        f'<td>{_e(_rank_label(rank))} {_DERIVED_LABEL}</td></tr>'
        f'<tr><td class="k">runner-up capture</td><td>{runner_up_desc} {_DERIVED_LABEL}</td></tr>'
        f'<tr><td class="k">mcp_seen (any capture, this host)</td>'
        f'<td><b>{"true" if seen else "false"}</b> {_DERIVED_LABEL}</td></tr>'
        "</table>"
    )

    platform_name = (verdict_row.get("verdict") or {}).get("platform")
    provenance_html = (
        _platforms_db_provenance_html(platforms_db_path, platforms_db_digest)
        if show_provenance else ""
    )
    if platforms_db is None:
        platform_html = provenance_html
    else:
        entry = _platform_row(platform_name, platforms_db)
        if entry is not None:
            platform_html = (
                provenance_html
                + '<h3><code>platforms.json</code> row in force</h3>'
                + _kv_table(_render_platform_fields(entry, selected))
            )
        else:
            platform_html = (
                provenance_html
                + '<p class="foot">No platforms.json row matched '
                f'({_e(platform_name) if platform_name else "no platform"}).</p>'
            )

    return other_hosts_html + facts_html + inputs_html + platform_html


_NARRATION_CAVEAT_OPEN = (
    '<div class="caveat"><b>Narration only. Never a reason for a verdict.</b> '
)


def _narration_block_html(llm_fields):
    """R22: stage 6's joined output row carries the candidate's own `llm`
    sub-object inline with every deterministic field - the only place on
    the panel an LLM-sourced value could render without the narration
    label stage 5 already carries. Called only when llm_fields is a
    non-empty dict; the caller renders nothing for None/UNKNOWN/empty."""
    return (
        _NARRATION_CAVEAT_OPEN
        + "These fields are stage 5's judgment layer, carried onto the "
        "joined output row - they may explain the facts above, never "
        "change them.</div>"
        + _kv_table(_flatten(llm_fields))
    )


def _render_output_stage(candidate):
    if candidate is UNKNOWN:
        return '<p class="null">UNKNOWN - no candidates row for this run.</p>'
    if candidate is None:
        return '<p class="null">This target never became an output row.</p>'
    llm_fields = candidate.get("llm")
    rest = {k: v for k, v in candidate.items() if k != "llm"}
    html = _kv_table(_flatten(rest))
    if llm_fields:
        html += _narration_block_html(llm_fields)
    return html


def _stage5_html(llm_row):
    if llm_row is UNKNOWN or llm_row is None:
        return (
            _NARRATION_CAVEAT_OPEN
            + "Stage 5 did not run for this target - there is no "
            f"{pipeline_reader.LLM_FILE} row to narrate, so this states that "
            "plainly rather than rendering an empty box.</div>"
        )
    return (
        _NARRATION_CAVEAT_OPEN
        + "The fields below are stage 5's judgment layer - they "
        "may explain the facts above, never change them.</div>"
        + _kv_table(_flatten(llm_row))
    )


def _seed_gist(seed):
    if seed is UNKNOWN or seed is None:
        return "no seed row"
    return f'{len(seed.get("sources") or [])} source(s)'


def _captures_gist(captures):
    if captures is UNKNOWN:
        return "no captures file"
    return f"{len(captures)} capture(s)"


def _state_gist(state):
    if state is UNKNOWN or state is None:
        return "not classified"
    return str(state.get("resolution_status"))


def _verdict_gist(verdict_row):
    if verdict_row is UNKNOWN or verdict_row is None:
        return "not judged"
    v = verdict_row.get("verdict") or {}
    return f'takeoverable: {v.get("takeoverable")} - {v.get("confidence")}'


def _candidate_gist(candidate):
    if candidate is UNKNOWN or candidate is None:
        return "no output row"
    contradictions = candidate.get("contradictions")
    if contradictions == UNKNOWN:
        return "contradictions unknown"
    return f'contradictions: {contradictions if contradictions else "none"}'


def _stage_details(num, name, gist, body_html, open_stage=False):
    return (
        f'<details class="stage"{" open" if open_stage else ""}>'
        f'<summary class="sh"><span class="num">{num}</span>'
        f'<span class="name">{_e(name)}</span>'
        f'<span class="gist">{_e(gist)}</span></summary>'
        f'<div class="sb">{body_html}</div>'
        "</details>"
    )


def render_target_panel(run_dir, target_id, host, platforms_db=None):
    """R05/R17: one target's whole pipeline history, six stages in pipeline
    order, stage 4 (the takeover judge) open by default - it is the stage a
    reviewer is here to check. platforms_db is resolved from a copy sitting
    beside the RUN's own data (resolve_run_platforms_db) - never this
    package's own darkhosts/platforms.json, which is not what stage 4 judged
    the run with and can silently disagree with it (F01). Explicitly passing
    platforms_db remains a test-only escape hatch (no provenance is known or
    rendered for it); every real caller leaves it None."""
    show_provenance = platforms_db is None
    if show_provenance:
        platforms_db, platforms_db_path, platforms_db_digest = resolve_run_platforms_db(run_dir)
    else:
        platforms_db_path = platforms_db_digest = None

    seed = pipeline_reader.read_seed(run_dir, target_id)
    captures = pipeline_reader.read_captures(run_dir, target_id)
    state = pipeline_reader.read_state(run_dir, target_id)
    verdict_rows = pipeline_reader.read_verdicts(run_dir, target_id)
    llm_row = pipeline_reader.read_llm(run_dir, target_id)
    candidate = pipeline_reader.read_candidate(run_dir, target_id)

    if verdict_rows is UNKNOWN:
        verdict_row = UNKNOWN
        other_verdict_hosts = ()
    else:
        verdict_row = next((r for r in verdict_rows if r.get("host") == host), None)
        # R28: a target can own more than one verdict row (one per dark host
        # it owns) - surface the hosts of the rows NOT selected here rather
        # than dropping them silently.
        other_verdict_hosts = sorted({
            r.get("host") for r in verdict_rows if r is not verdict_row
        }, key=lambda h: (h is None, h))

    # R16: a per-host flag/selection must be computed on THIS host's captures
    # alone - a target can carry more than one vhost, and reading the whole
    # target's captures would let a sibling host's evidence leak into a
    # judgement labelled as being about this one. `host is None` (the
    # DEAD_A_RECORD, no-dark-name case) has no host to filter by, so the
    # target's whole capture set stands in for it.
    all_captures = [] if captures is UNKNOWN else captures
    captures_for_stage4 = (
        all_captures if host is None else [c for c in all_captures if c.get("host") == host]
    )

    verdict_fields = verdict_row.get("verdict") or {} if isinstance(verdict_row, dict) else {}
    platform_name = verdict_fields.get("platform")
    verdict_method = verdict_fields.get("method")
    entry = _platform_row(platform_name, platforms_db)
    selected_for_discriminating, _rank, _runner_up = _select_capture(captures_for_stage4)
    # R21: the body is discriminating evidence only when it is what actually
    # separated this group's cases - the matched platform's own confirmation
    # route being a body fingerprint, or (no platform matched at all) nothing
    # else decided either. A registry lookup (RDAP_UNREGISTERED) decides the
    # verdict on its own regardless of whether a platform pattern happened to
    # match too, so it is excluded here even though `entry` can be non-None.
    body_is_discriminating = (
        verdict_method != "RDAP_UNREGISTERED"
        and (entry is None or entry.get("confirmation") == "body")
    )
    discriminating_html = (
        _discriminating_body_html(selected_for_discriminating) if body_is_discriminating else ""
    )

    stages = (
        _stage_details(1, "Seed", _seed_gist(seed),
                        _stage_dict_html(seed, "This target has no seed row in this run.")),
        _stage_details(2, "Captures", _captures_gist(captures), _render_captures_stage(captures)),
        _stage_details(3, "Classify", _state_gist(state),
                        _render_classify_stage(state, captures)),
        _stage_details(4, "Takeover judge", _verdict_gist(verdict_row),
                        _stage4_html(verdict_row, captures_for_stage4, platforms_db,
                                     platforms_db_path, platforms_db_digest, show_provenance,
                                     other_verdict_hosts),
                        open_stage=True),
        _stage_details(5, "LLM narration",
                        "absent for this run" if llm_row is UNKNOWN or llm_row is None else "present",
                        _stage5_html(llm_row)),
        _stage_details(6, "Output row", _candidate_gist(candidate),
                        _render_output_stage(candidate)),
    )
    return '<div class="panel">' + discriminating_html + "".join(stages) + "</div>"
