"""RV11: the payload contract - numbers AND their prose travel together,
server-owned (dashboard-review.md, 2026-08-24; DASHBOARD.md's "the payload
contract" section).

Every module in this package today is render-and-compute in the same
breath: the function that derives a number also emits the HTML sentence
that qualifies it, in the same call. That means no consumer other than this
server's own HTML renderer can ever exist, and it has already produced a
real bug, not a hypothetical one: `funnel.py`'s in-snapshot RDAP-coverage
fallback (`_fallback_coverage_stage_html`) and `watch_reader.py`'s
watcher-run coverage rung (`render_takeoverable_stage`) each independently
built the sentence "Coverage first: RDAP has run on N of M names — P%. For
Q% of this inventory there is no registration data at all." - two authors
of one sentence, each computing its own `pct`/`absent_pct` from the same
two numbers. `coverage_figure`/`render_coverage_caveat_html` below are now
the one producer and the one consumer both callers share; a caveat wording
change here changes both callers' rendered pages with no second edit.

THE SERVER OWNS THE PROSE: a `Figure`'s `population` and `caveat` are plain
text, never markup - `assert_no_html` enforces this recursively over any
payload shape (dict / list / tuple / namedtuple), so a caller can't
smuggle a `<b>` or `&amp;` back into the payload out of habit. The renderer
consuming a `Figure` is where markup gets added (bolding, an HTML-escaped
copy of the caveat) - the escaping decision belongs there, never to the
payload itself (req 4).

stdlib only: collections + html + re. No file I/O, no network.
"""
import collections
import datetime
import html as html_lib
import re
import sqlite3

# `population` names the scope a figure's value is counted over (e.g. "21
# names - 9.5%"); `caveat` is a plain-text sentence qualifying the value
# (e.g. an absence warning) - both optional, both prose, never markup.
Figure = collections.namedtuple("Figure", ["value", "population", "caveat"], defaults=[None, None])


class PayloadHtmlLeak(Exception):
    """A payload value looks like it carries HTML markup - the contract
    this module exists to enforce is data-only. The escaping/markup
    decision belongs to whatever renders the payload, never to the payload
    itself (req 4)."""


_TAG_RE = re.compile(r"<[a-zA-Z/!]")
_ENTITY_RE = re.compile(r"&[a-zA-Z#][a-zA-Z0-9#]*;")


def _check_string(value, path):
    if _TAG_RE.search(value):
        raise PayloadHtmlLeak(f"{path}: looks like an HTML tag: {value!r}")
    if _ENTITY_RE.search(value):
        raise PayloadHtmlLeak(f"{path}: looks like an HTML entity: {value!r}")


def assert_no_html(payload, path="payload"):
    """Raise `PayloadHtmlLeak` if any string anywhere inside `payload`
    (walked recursively through dict / list / tuple, including namedtuples
    such as `Figure`) looks like HTML - an opening tag (`<b>`) or a named/
    numeric entity (`&amp;`, `&#39;`). Call this over a whole pane's payload
    once it is built, so a caveat sentence assembled from HTML-flavoured
    fragments is caught at construction, never discovered later at render."""
    if isinstance(payload, str):
        _check_string(payload, path)
    elif isinstance(payload, dict):
        for key, value in payload.items():
            assert_no_html(value, f"{path}[{key!r}]")
    elif isinstance(payload, tuple) and hasattr(payload, "_fields"):
        for field, value in zip(payload._fields, payload):
            assert_no_html(value, f"{path}.{field}")
    elif isinstance(payload, (list, tuple)):
        for i, value in enumerate(payload):
            assert_no_html(value, f"{path}[{i}]")


def coverage_figure(checked, total):
    """The RDAP-coverage `Figure` both callers share: `value` is the
    checked count, `population` is "{total} names — {pct}%" (plain text,
    computed once here), `caveat` is the one-sentence absence warning. Pure
    function of the two counts - no DB, no HTML."""
    pct = round(100 * checked / total, 1) if total else 0.0
    absent_pct = round(100 - pct, 1) if total else 0.0
    return Figure(
        value=checked,
        population=f"{total:,} names — {pct}%",
        caveat=f"For {absent_pct}% of this inventory there is no registration data at all.",
    )


_TAG_STRIP_RE = re.compile(r"<[^>]+>")


def plain_text(html_fragment):
    """Strip an already-built HTML fragment down to the plain-text `Figure`
    field RV12 needs, for a caveat/meaning whose CONTENT is a template
    constant or builder function this module's caller already owns - one
    producer (that template/builder), never a second, independently-authored
    plain-text version of the same sentence. `html.unescape` turns every
    entity into its literal character (`&amp;` -> `&`), which also satisfies
    `assert_no_html`'s entity check as a side effect."""
    return html_lib.unescape(_TAG_STRIP_RE.sub("", html_fragment)).strip()


def to_jsonable(value):
    """RV14: the same recursive walk `assert_no_html` already does, turned
    into a converter rather than a checker - so a `build_payload` dict (a
    `Figure`, a `derivations.Card`, a `cards.PartitionSpec`, a `sqlite3.Row`,
    a `set` of hosts/arms, a `datetime` anchor, plain dict/list/tuple
    nesting) becomes exactly what `json.dumps` can serialise, with nothing
    hand-picked field-by-field. Any namedtuple (checked via `_fields`,
    before the generic tuple/list branch - a namedtuple is itself a tuple
    subclass) becomes a plain field->value dict; a `set` becomes a sorted
    list, since JSON has no set type and every set this package builds
    (hosts, arm names) sorts safely; a `datetime` becomes its ISO string.

    ponytail: a handful of `cards.render_card` kwargs bags (funnel.py's
    per-zone `pill` dict) carry a Python formatter FUNCTION as a value -
    render config, not a data fact, and not meaningfully JSON-able. Rather
    than crash `json.dumps` on it or silently drop the key, a callable is
    rendered as its own name so it's visibly a function reference, never
    mistaken for real data; upgrade path if a JSON consumer ever needs pill
    styling is to expose the STRATEGY (e.g. the column values themselves),
    not the function.

    Anything already JSON-native (str/int/float/bool/None) passes through
    unchanged."""
    if hasattr(value, "_fields"):
        return {field: to_jsonable(v) for field, v in zip(value._fields, value)}
    if isinstance(value, sqlite3.Row):
        return {key: to_jsonable(value[key]) for key in value.keys()}
    if isinstance(value, dict):
        return {key: to_jsonable(v) for key, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, set):
        return sorted(to_jsonable(v) for v in value)
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if callable(value):
        return f"<function:{getattr(value, '__name__', repr(value))}>"
    return value


def render_coverage_caveat_html(figure):
    """The one place a `coverage_figure` `Figure` becomes markup - a caller
    embeds this fragment inside its own `<div class="caveat ...">` rather
    than building the "Coverage first ..." sentence itself. Raises
    `PayloadHtmlLeak` first if the figure was somehow built with markup
    already in it (defence in depth, not the primary check - callers build
    figures with `coverage_figure`, which never emits markup)."""
    assert_no_html(figure)
    return (
        f'<b>Coverage first: RDAP has run on {figure.value:,} of {figure.population}.</b> '
        f'{html_lib.escape(figure.caveat)}'
    )
