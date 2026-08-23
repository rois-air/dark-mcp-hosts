"""D10: the card renderer used by every finding on every screen.

The previous layer's report was 24 headings, 23 tables, 26 collapsed
<details> and ZERO <h2> - "attach the query to the number" was implemented
thoroughly, "say what the number means" was never specified. This module is
the fix: one shape, used everywhere.

A card is, in this order: h3 heading naming the FINDING with its number in
it (never the axis) -> one plain-language .means sentence -> the table ->
an optional .caveat, placed here so it sits next to the number it qualifies,
never as a footnote below the query -> the SQL that produced the rows,
collapsed in <details> -> optional follow-up questions.

`heading`/`meaning`/`caveat` are trusted HTML authored by the caller (same
convention as targets.py's static caveat block) - they are Python string
literals written by a developer, never request data. Table CELL VALUES come
from the database and are always escaped, with one narrow exception: `raw`
maps a column to a FIXED, developer-authored `{cell_value: trusted_html}`
table (a closed enum a CASE SQL expression can produce), for a cell that
needs an inline `<code>`/`<span>` a plain gloss can't give it. Never key a
`raw` entry on open-ended DB text.

Two invariants are enforced by `render_card` itself, so every caller gets
them for free rather than by discipline: a heading with no digit in it is
rejected (a heading is required to name the finding's number, not just its
axis), and a `partition` whose declared external total disagrees with the
sum of the rendered rows raises instead of rendering a silently wrong table.

A follow-up question (D17) is a link into the chat (`/drill`), carrying both
the question text and this card's own SQL as `q`/`sql` query params - so
following one pre-seeds the chat with the exact query that produced the
number being asked about, never a fresh unscoped question.

stdlib only: html + re + collections + urllib.parse (string encoding only,
no socket opened by that module). No file I/O, no network.
"""
import collections
import html as html_lib
import re
from urllib.parse import urlencode

PartitionSpec = collections.namedtuple(
    "PartitionSpec", ["column", "expected_total", "label", "pct_column"], defaults=[None]
)

# The previous layer's internal topic codes - meaningless without
# RUN-2026-08-13.md (T-A .. T-J) or prd.json (T1 .. T25) open beside them -
# plus this layer's own D-family story ids (prd.json's D01 .. D58 and
# beyond), which are exactly as meaningless to a reader with prd.json
# closed. They may live on as anchor ids (not checked here) but must never
# appear in any visible card or section text - every caller-authored string
# the renderer puts on the page: heading, meaning, caveat, followups, gloss
# values, partition.label, headers, and render_section's title/subtitle.
_TOPIC_CODE_RE = re.compile(r"\bT-[A-Z]\b|\bT(?:[1-9]|1[0-9]|2[0-5])\b|\bD[0-9]{2}\b")


class PartitionMismatch(Exception):
    """A partition card's declared external total disagrees with the sum
    of its own rows - raised instead of rendering a table that claims to
    partition something it doesn't."""


def _e(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _reject_topic_codes(*texts):
    for text in texts:
        if text and _TOPIC_CODE_RE.search(text):
            raise ValueError(f"card text names an internal topic code: {text!r}")


def assert_no_topic_codes(*texts):
    """The same guard `render_card`/`render_raw_card` apply to their own
    inputs, exposed for a module that renders visible text outside either
    path (e.g. targets.py's static caveat block) - so every route shares one
    place this check can ever be made, rather than a second copy of it."""
    _reject_topic_codes(*texts)


def _check_visible_text(heading, meaning, caveat=None, followups=None,
                         gloss=None, partition=None, headers=None, extra_html=None,
                         raw=None):
    if not any(ch.isdigit() for ch in heading):
        raise ValueError(f"card heading carries no number: {heading!r}")
    texts = [heading, meaning, caveat, extra_html]
    if followups:
        texts.extend(followups)
    if headers:
        texts.extend(headers)
    if partition is not None:
        texts.append(partition.label)
    if gloss:
        for col_gloss in gloss.values():
            texts.extend(col_gloss.values())
    if raw:
        for col_raw in raw.values():
            texts.extend(col_raw.values())
    _reject_topic_codes(*texts)


def first_use_gloss(value, gloss_dict, seen):
    """<code>value</code>, with a '— description' <span class="gloss"> appended
    the first time `value` is found in `seen` (a plain set the caller owns
    and reuses across one render) and bare on every later occurrence - D36's
    'route every enum through cards' gloss mechanism on first use', exposed
    here so a renderer that isn't building a `render_card` table (a funnel
    stage, a targets-table cell) can still glue a bare enum to its meaning
    the same way `_render_table` does below."""
    text = _e(value)
    desc = gloss_dict.get(value) if gloss_dict else None
    if desc is None:
        return f"<code>{text}</code>"
    rendered = f"<code>{text}</code>"
    if value not in seen:
        seen.add(value)
        rendered += f' <span class="gloss">— {_e(desc)}</span>'
    return rendered


def first_use_pill(value, gloss_dict, pill_dict, seen):
    """Same first-use-gloss contract as `first_use_gloss`, but the value
    renders inside a `<span class="pill ...">` (severity-coloured, D42)
    instead of `<code>` - the gloss still sits OUTSIDE the pill, exactly as
    it sits outside `<code>` above, so a caller can't accidentally colour
    the explanatory text along with the enum token."""
    text = _e(value)
    variant = (pill_dict or {}).get(value, "")
    variant_cls = f" {variant}" if variant else ""
    rendered = f'<span class="pill{variant_cls}">{text}</span>'
    desc = gloss_dict.get(value) if gloss_dict else None
    if desc is not None and value not in seen:
        seen.add(value)
        rendered += f' <span class="gloss">— {_e(desc)}</span>'
    return rendered


def _pill_variant(spec, value):
    """`spec` is either a {value: variant} dict (an enumerable axis, e.g.
    evidence tier) or a callable(value) -> variant (a shape rule over an
    open-ended string, e.g. paas_zone_by_watchlist's `seen_by`, which is
    composed from however many arms matched and can't be enumerated up
    front)."""
    if callable(spec):
        return spec(value) or ""
    return (spec or {}).get(value, "")


def _fmt_numeric(value):
    """Thousands-separated for a plain int cell (never a bool, never a
    pre-formatted string like SQL's own '42.7%') - D36: five-digit counts
    must never render as a bare, hard-to-scan digit run."""
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:,}"
    return _e(value)


def _render_table(card, headers, numeric_columns, gloss, partition, mono_columns=(), pill=None, raw=None):
    seen_gloss = collections.defaultdict(set)

    def cell(col_name, value):
        numeric = col_name in numeric_columns
        cls = ' class="n"' if numeric else (' class="mono"' if col_name in mono_columns else "")
        raw_map = (raw or {}).get(col_name) if raw else None
        if raw_map and value in raw_map:
            return f"<td{cls}>{raw_map[value]}</td>"
        pill_spec = (pill or {}).get(col_name) if pill else None
        col_gloss = gloss.get(col_name) if gloss else None
        if pill_spec is not None:
            variant = _pill_variant(pill_spec, value)
            variant_cls = f" {variant}" if variant else ""
            text = _fmt_numeric(value) if numeric else _e(value)
            rendered = f'<span class="pill{variant_cls}">{text}</span>'
            if col_gloss and value in col_gloss and value not in seen_gloss[col_name]:
                seen_gloss[col_name].add(value)
                rendered += f' <span class="gloss">— {_e(col_gloss[value])}</span>'
            return f"<td{cls}>{rendered}</td>"
        if col_gloss and value in col_gloss:
            return f"<td{cls}>{first_use_gloss(value, col_gloss, seen_gloss[col_name])}</td>"
        text = _fmt_numeric(value) if numeric else _e(value)
        return f"<td{cls}>{text}</td>"

    header_cells = []
    for header, col_name in zip(headers, card.columns):
        cls = ' class="n"' if col_name in numeric_columns else ""
        header_cells.append(f"<th{cls}>{_e(header)}</th>")
    thead = "<tr>" + "".join(header_cells) + "</tr>"
    body = "".join(
        "<tr>" + "".join(cell(col, val) for col, val in zip(card.columns, row)) + "</tr>"
        for row in card.rows
    )

    tfoot = ""
    if partition is not None:
        idx = card.columns.index(partition.column)
        actual = sum(row[idx] for row in card.rows)
        if actual != partition.expected_total:
            raise PartitionMismatch(
                f"partition column {partition.column!r} sums to {actual}, "
                f"expected {partition.expected_total}"
            )
        label_colspan = max(idx, 1)
        pct_idx = card.columns.index(partition.pct_column) if partition.pct_column else None
        trailing_cells = []
        for i in range(idx + 1, len(card.columns)):
            if i == pct_idx:
                # D60: the arithmetic sum of the body rows' OWN rendered
                # percentages, never a hardcoded "100%" - if rounding
                # leaves it short of 100 (mockup's own tfoot sketch doesn't
                # match its own rows either), that gap prints as-is.
                pct_sum = round(sum(float(row[pct_idx].rstrip("%")) for row in card.rows), 1)
                trailing_cells.append(f'<td class="n">{pct_sum}%</td>')
            else:
                trailing_cells.append("<td></td>")
        trailing = "".join(trailing_cells)
        tfoot = (
            "<tfoot><tr>"
            f'<td colspan="{label_colspan}">{_e(partition.label)}</td>'
            f'<td class="n">{actual:,}</td>'
            f"{trailing}"
            "</tr></tfoot>"
        )

    return f"<table><thead>{thead}</thead><tbody>{body}</tbody>{tfoot}</table>"


def render_card(heading, meaning, card, *, headers=None, numeric_columns=(),
                 gloss=None, partition=None, caveat=None, overstate=False,
                 followups=None, anchor=None, mono_columns=(), pill=None,
                 details_note=None, extra_html="", raw=None, snapshot=None):
    """Render one finding card from a `derivations.Card`.

    `snapshot` (D77), when given, is threaded onto every follow-up link this
    card renders - a card built from one run's own data (e.g. the drill
    screen's state-distribution card) must send a follow-up back to THAT
    run, not to whichever run `/drill` falls back to when `snapshot` is
    absent from the request (the latest). Omit it for a card whose question
    genuinely isn't about one run (the pooled funnel/targets cards), where
    falling back to the latest run is correct, not a bug.

    Raises `ValueError` if the visible-text checks fail (no number in the
    heading, or a topic code leaking into heading/meaning/caveat/followups/
    gloss/partition.label/headers/extra_html), and `PartitionMismatch` (naming
    the mismatch) if `partition` is given and its `expected_total` disagrees
    with the sum of the rendered rows - both named in the exception so the
    failure points at the offending card.

    `details_note` is an optional `<p class="note">` appended INSIDE the
    collapsed query `<details>`, below the `<pre>` - for a fact about the
    query itself (e.g. what a differently-grained count of the same rows
    would have given) that belongs next to the SQL, not in the caveat above
    it. `extra_html` is trusted HTML appended after the caveat and before the
    SQL details - for content that isn't table-shaped (e.g. a drilldown's
    otherwise-collapsed remaining states, made reachable rather than left
    unreachable everywhere on the page).

    `raw` is `{col_name: {exact_cell_value: trusted_html}}` - for a FIXED,
    developer-authored set of cell values (e.g. the closed enum a CASE SQL
    expression can produce) that need markup a plain gloss/pill can't give
    them, such as an inline `<code>` around one token inside a longer
    sentence. Like `heading`/`meaning`/`caveat`, the HTML is trusted - only
    use it keyed on values from a closed set you wrote yourself, never on
    open-ended DB text.

    `followups` items are normally a plain question string, seeded with this
    card's own `card.sql` - but a followup may instead be a `(question, sql)`
    pair when the card's own query can't answer that particular question
    (D82: a single-run state partition has no source column, so "which
    source ..." needs a query of its own rather than being forced to share
    one that can't answer it).
    """
    followup_pairs = [f if isinstance(f, (tuple, list)) else (f, card.sql) for f in (followups or [])]
    followup_texts = [q for q, _sql in followup_pairs]
    _check_visible_text(heading, meaning, caveat, followup_texts, gloss, partition, headers, extra_html, raw)
    try:
        table_html = _render_table(
            card, headers or card.columns, set(numeric_columns), gloss, partition,
            mono_columns=set(mono_columns), pill=pill, raw=raw,
        )
    except PartitionMismatch as exc:
        raise PartitionMismatch(f'card "{heading}": {exc}') from exc

    caveat_html = ""
    if caveat:
        variant = " danger" if overstate else ""
        caveat_html = f'<div class="caveat{variant}">{caveat}</div>'

    note_html = f'<p class="note">{details_note}</p>' if details_note else ""
    sql_html = (
        f'<details><summary>show the query</summary><pre>{_e(card.sql)}</pre>'
        f'{note_html}</details>'
    )
    followups_block = followup_links_html(followup_pairs, snapshot=snapshot)

    anchor_attr = f' id="{_e(anchor)}"' if anchor else ""
    return (
        f'<div class="card"{anchor_attr}>'
        f"<h3>{heading}</h3>"
        f'<p class="means">{meaning}</p>'
        f"{table_html}"
        f"{caveat_html}"
        f"{extra_html}"
        f"{sql_html}"
        f"{followups_block}"
        "</div>"
    )


def followups_html(sql, questions, snapshot=None):
    """The `<div class="followups">` block on its own - `render_card`'s own
    followups are built from this (one place emits the markup); callers
    whose content isn't `Card`-shaped (D43: `render_raw_card` callers like
    runs.py's overlap matrix) call this directly with their own real SQL,
    so a followup link never points at manufactured or absent SQL.

    `snapshot` (D77), when given, is added to the link's query string, so
    a follow-up built from a run-scoped card reopens `/drill` on THAT run
    rather than silently falling back to the latest one - `/drill`'s own
    `resolve_snapshot` degrades an explicit-but-unknown snapshot with a
    visible note, but a follow-up link that never named one at all used to
    switch runs with no note whatsoever."""
    if not questions:
        return ""
    return followup_links_html([(q, sql) for q in questions], snapshot=snapshot)


def followup_links_html(items, snapshot=None):
    """Same block `followups_html` renders, for a card whose followups don't
    all share one query (D82: a card's own `card.sql` can't answer every
    question attached to it - e.g. a single-run state partition has no
    source column, so "which source contributed the most ..." needs its own
    query). `items` is `[(question, sql), ...]`, one pair per link, each
    seeded with the query that can actually answer IT - never a shared `sql`
    a caller with genuinely different per-question queries would otherwise
    have to fake."""
    if not items:
        return ""
    _reject_topic_codes(*(q for q, _sql in items))
    extra = {"snapshot": snapshot} if snapshot else {}
    links = "".join(
        f'<a href="/drill?{urlencode({"q": q, "sql": sql, **extra})}">{_e(q)}</a>'
        for q, sql in items
    )
    return f'<div class="followups"><div class="lbl">Ask about this</div>{links}</div>'


def run_link_html(snapshot, text=None):
    """A link to that run's own drilldown (/drill?snapshot=...) - every
    reference to a run's name on the Runs screen (a heading, a matrix
    diagonal cell, a diff-card's run name) should be reachable without
    going back to the picker and re-selecting it there (D46)."""
    label = _e(text if text is not None else snapshot)
    return f'<a href="/drill?{urlencode({"snapshot": snapshot})}">{label}</a>'


def render_raw_card(inner_html, anchor=None):
    """Wrap already-rendered HTML in the same outer `<div class="card">`
    shell `render_card` uses, for content that isn't shaped as
    heading+table+caveat (the funnel's stage list, the runs screen's overlap
    matrix, ...) - so no route ever hand-rolls `class="card"` itself. The
    same topic-code guard applies, run against the visible (tag-stripped)
    text, so a stray internal code can't leak through this path either."""
    _reject_topic_codes(re.sub(r"<[^>]+>", " ", inner_html))
    anchor_attr = f' id="{_e(anchor)}"' if anchor else ""
    return f'<div class="card"{anchor_attr}>{inner_html}</div>'


def render_section(section_id, title, subtitle, card_html_list):
    """Wrap rendered cards in one <section><h2> - the real hierarchy the
    previous layer never had (24 headings, 26 <details>, zero <h2>).

    Raises `ValueError` if `title`/`subtitle` name an internal topic code -
    the same guard `render_card` applies to its own visible-text inputs."""
    _reject_topic_codes(title, subtitle)
    sub = f' <span class="n">{subtitle}</span>' if subtitle else ""
    return f'<section id="{_e(section_id)}"><h2>{title}{sub}</h2>' + "".join(card_html_list) + "</section>"


class BarePercentageError(Exception):
    """A '%' rendered on a route outside a pattern the caller has already
    vetted as a single-population rate (DASHBOARD.md: "percentages only
    ever within a single run/population"). funnel.py's own
    `FunnelPooledPercentageError`/`_assert_no_pooled_percentage` predates
    this and keeps its own name and its own extra per-arm validation; this
    is the generic version so /targets and /runs can run the same class of
    check (D55: the guard used to run over the funnel page only)."""


_DETAILS_RE = re.compile(r"<details>.*?</details>", re.DOTALL)
_HREF_RE = re.compile(r'href="[^"]*"')


def assert_no_bare_percentage(page_name, html_text, allowed_patterns=()):
    """Strip `<details>` (SQL text can contain a literal '%', e.g. a LIKE
    clause), every `href="..."` (a followup link's urlencoded SQL carries
    percent-escapes like %3F), then every caller-supplied ALREADY-VETTED
    pattern - each one naming a specific, single-population rate this route
    is known to render, never a bare "strip all '%'" - and raise if a '%'
    survives, naming the route so a failure points at the offending page."""
    remaining = _DETAILS_RE.sub("", html_text)
    remaining = _HREF_RE.sub("", remaining)
    for pattern in allowed_patterns:
        remaining = pattern.sub("", remaining)
    if "%" in remaining:
        raise BarePercentageError(
            f"{page_name}: a '%' rendered outside the named, already-vetted "
            f"patterns this route allows: ...{remaining[max(remaining.index('%') - 40, 0):remaining.index('%') + 10]}..."
        )
