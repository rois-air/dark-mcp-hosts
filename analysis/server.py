"""python -m analysis serve [--port N] [--db PATH] [--snapshots-root PATH]

A single stdlib process serving every screen (Funnel / Targets / Runs /
Drilldown & chat / Review) over the live census.sqlite. Binds 127.0.0.1 ONLY - every
page is full of real hostnames, so this must never be reachable off-box.

stdlib only: http.server + sqlite3. Two outbound exceptions to "no network
path", both wired up in do_POST: the `claude` subprocess the chat (D15/D16)
shells out to (D27), and the review console's one reviewer-triggered GET
per host (R10, analysis/recheck.py) - never issued from a GET handler.
"""
import html
import http.server
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit

from . import chat, claimable, decisions, funnel, load, payload, recheck, review, runs, targets

DEFAULT_PORT = 8765


def _default_now():
    return datetime.now(timezone.utc).isoformat()

NAV = (
    ("funnel", "Funnel"),
    ("targets", "Targets"),
    ("runs", "Runs"),
    ("drill", "Drilldown &amp; chat"),
    ("review", "Review"),
    ("claimable", "Claimable"),
)

_STYLE = """
:root{
  --bg:#fbfbfa; --panel:#fff; --ink:#1a1a18; --mut:#6b6b66; --line:#e3e3df;
  --accent:#2f5d50; --accent-soft:#e8f0ed; --warn:#8a5a00; --warn-soft:#fdf3e0;
  --bad:#8b2f2f; --bad-soft:#fbeceb; --code:#f5f5f3;
  --b1:#2f5d50; --b2:#5c8a7a; --b3:#a8c0b6; --b4:#d8d8d4;
}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){
  --bg:#161816; --panel:#1e211f; --ink:#e8e8e4; --mut:#9a9a94; --line:#2f3331;
  --accent:#7fbfa8; --accent-soft:#1d2a26; --warn:#d9a441; --warn-soft:#2a2214;
  --bad:#d98080; --bad-soft:#2b1a1a; --code:#171a19;
  --b1:#7fbfa8; --b2:#4e7d6d; --b3:#33544a; --b4:#2b2f2d;
}}
:root[data-theme="dark"]{
  --bg:#161816; --panel:#1e211f; --ink:#e8e8e4; --mut:#9a9a94; --line:#2f3331;
  --accent:#7fbfa8; --accent-soft:#1d2a26; --warn:#d9a441; --warn-soft:#2a2214;
  --bad:#d98080; --bad-soft:#2b1a1a; --code:#171a19;
  --b1:#7fbfa8; --b2:#4e7d6d; --b3:#33544a; --b4:#2b2f2d;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:16px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}
.wrap{max-width:1360px;margin:0 auto;padding:0 20px 80px}
/* RV29: the funnel is the one screen that must fit with no scrolling - the
   other routes keep their full, comfortable chrome; only the funnel tightens
   the shared header/banner/nav down to what one screen has room for. */
body[data-tab="funnel"] .wrap{padding-bottom:6px}
body[data-tab="funnel"] header.top .wrap{padding-top:4px}
body[data-tab="funnel"] h1{font-size:15px;margin:0}
body[data-tab="funnel"] .sub{display:none}
body[data-tab="funnel"] nav a{padding:3px 8px;font-size:12px}
body[data-tab="funnel"] .banner{font-size:10.5px;padding:3px 8px;margin:0 0 4px;line-height:1.3}
body[data-tab="funnel"] .findings-collapse{margin-top:4px;padding-top:3px}
header.top{border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:5}
header.top .wrap{padding-top:16px;padding-bottom:0}
h1{font-size:20px;margin:0 0 3px;letter-spacing:-.01em}
.sub{color:var(--mut);font-size:14px;margin:0 0 12px}
.banner{background:var(--accent-soft);border:1px solid var(--line);border-radius:7px;
  padding:9px 12px;font-size:13px;color:var(--mut);margin:0 0 14px;line-height:1.5}
.banner b{color:var(--ink);font-weight:600}
nav{display:flex;gap:2px;flex-wrap:wrap}
nav a{background:none;border:0;border-bottom:2px solid transparent;padding:9px 14px;
  font:inherit;font-size:15px;color:var(--mut);cursor:pointer;border-radius:5px 5px 0 0;
  text-decoration:none;display:inline-block}
nav a:hover{background:var(--accent-soft);color:var(--ink)}
nav a[aria-selected=true]{color:var(--accent);border-bottom-color:var(--accent);font-weight:600}
section[hidden]{display:none}
h2{font-size:17px;margin:34px 0 4px;letter-spacing:-.01em;
  padding-bottom:6px;border-bottom:1px solid var(--line)}
h2 .n{color:var(--mut);font-weight:400;font-size:14px;margin-left:8px}
h4{font-size:15px;margin:0 0 8px;letter-spacing:-.005em}
h4 .n{color:var(--mut);font-weight:400;font-size:13px;margin-left:6px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:9px;
  padding:16px 18px;margin:14px 0}
.card h3{font-size:16px;margin:0 0 6px;line-height:1.4;letter-spacing:-.005em}
.card .means{color:var(--mut);font-size:14px;margin:0 0 13px;max-width:74ch}
table{border-collapse:collapse;width:100%;font-size:14px;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td.n,th.n{text-align:right}
tr:last-child td{border-bottom:0}
tfoot td{border-top:2px solid var(--line);border-bottom:0;font-weight:600}
.gloss{color:var(--mut);font-size:13px}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
details{margin-top:12px;border-top:1px dashed var(--line);padding-top:9px}
summary{cursor:pointer;color:var(--mut);font-size:13px;user-select:none}
summary:hover{color:var(--accent)}
pre{background:var(--code);border:1px solid var(--line);border-radius:6px;padding:11px 13px;
  overflow-x:auto;font-size:13px;line-height:1.5;margin:9px 0 0}
.followups{margin-top:13px;padding-top:11px;border-top:1px dashed var(--line)}
.followups .lbl{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);
  margin-bottom:7px}
.followups a{display:block;color:var(--accent);text-decoration:none;font-size:14px;
  padding:4px 0 4px 17px;position:relative}
.followups a:before{content:"→";position:absolute;left:0;opacity:.55}
.followups a:hover{text-decoration:underline}
.caveat{background:var(--warn-soft);border-left:3px solid var(--warn);border-radius:0 6px 6px 0;
  padding:10px 13px;font-size:13px;color:var(--ink);margin:12px 0 0;line-height:1.55}
.caveat b{color:var(--warn)}
.danger{background:var(--bad-soft);border-left-color:var(--bad)}
.danger b{color:var(--bad)}
/* funnel - RV29: every rule below is sized to fit the whole /funnel page (four
   stages + the deleted preamble's inline replacements) in one screen with no
   vertical scroll, tighter than this same shell's general-purpose defaults. */
#funnel{margin-top:2px}
#funnel h2{margin-top:0;font-size:13px;padding-bottom:2px}
#funnel .card{margin:2px 0;padding:6px 10px}
#funnel details{margin-top:3px;padding-top:3px}
#funnel summary{font-size:11px}
#funnel .caveat{font-size:10.5px;line-height:1.3;padding:4px 8px;margin-top:4px}
#funnel .stage{padding:2px 0}
.stage{display:flex;align-items:flex-start;gap:16px;padding:8px 0;border-bottom:1px solid var(--line)}
.stage:last-child{border-bottom:0}
.stage .lab{width:190px;flex:none}
.stage .lab .t{font-weight:600;font-size:14px}
.stage .lab .s{color:var(--mut);font-size:12px}
.stage .val{flex:1}
.stage .big{font-size:16px;font-weight:640;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.stage .big small{font-size:12px;font-weight:400;color:var(--mut);margin-left:7px;letter-spacing:0}
.stage .val>p.gloss{font-size:10.5px;line-height:1.25;margin:3px 0 0}
.strip{display:flex;height:5px;border-radius:4px;overflow:hidden;margin-top:4px;background:var(--b4)}
.strip i{display:block;height:100%}
.legend{display:flex;gap:10px;flex-wrap:wrap;margin-top:2px;font-size:10px;color:var(--mut)}
.legend span{display:flex;align-items:center;gap:5px}
.legend em{width:9px;height:9px;border-radius:2px;font-style:normal}
/* RV29: a grid, not a flex row - flex sized each band to its own text's
   intrinsic width (long tier sentences), so all four stacked full-width
   instead of sitting side by side; a grid column caps each band's width so
   its own text wraps within it instead of stretching the band. */
.bands{display:grid;grid-template-columns:repeat(4,1fr);gap:5px;margin-top:2px}
.band{border:1px solid var(--line);border-radius:7px;padding:2px 6px;background:var(--bg)}
.band .k{font-size:10.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut)}
.band .v{font-size:15px;font-weight:640;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.band .v small{font-size:10px;font-weight:400;color:var(--mut)}
/* RV29: the per-tier gloss (RV05) is required, verbatim, inside every one of
   the four bands - it cannot be shortened or removed. Tightening its own
   type size/line-height (never its wording) is what makes four of these
   fit in one row without the page growing past one screen. */
.band .v p.gloss{font-size:10px;line-height:1.2;margin:2px 0 0}
#funnel .band .v details{font-size:10px;margin-top:2px;padding-top:2px}
.band .v ul.states{list-style:none;margin:2px 0 0;padding:0;font-size:10px;font-weight:400}
.band .v ul.states li{margin-top:1px}
.band .v ul.states code{font-size:10px}
.band .v ul.states small{display:block;color:var(--mut)}
/* filters + table screen */
.filters{display:flex;gap:9px;flex-wrap:wrap;align-items:center;background:var(--panel);
  border:1px solid var(--line);border-radius:9px;padding:12px 14px;margin:14px 0}
.filters label{font-size:12px;color:var(--mut);display:flex;flex-direction:column;gap:3px}
.filters select,.filters input{font:inherit;font-size:14px;padding:5px 8px;border-radius:6px;
  border:1px solid var(--line);background:var(--bg);color:var(--ink)}
/* RV31: checkbox-group replacement for the old <select multiple> */
.cbgroup{border:1px solid var(--line);border-radius:6px;padding:4px 8px;display:flex;
  flex-direction:column;gap:2px;font-size:12px;color:var(--mut);background:var(--bg)}
.cbgroup legend{font-size:12px;color:var(--mut);padding:0 3px}
.cbgroup legend .clear{margin-left:6px;color:var(--accent);text-decoration:none}
.cbgroup legend .clear:hover{text-decoration:underline}
.cbgroup label.cb{display:flex;align-items:center;gap:5px;font-size:13px;color:var(--ink);
  white-space:nowrap}
.active-filters{flex-basis:100%;font-size:12px;color:var(--mut)}
.pill{display:inline-block;padding:1.5px 7px;border-radius:20px;font-size:12px;font-weight:600;
  background:var(--accent-soft);color:var(--accent);white-space:nowrap}
.pill.g{background:var(--warn-soft);color:var(--warn)}
.pill.r{background:var(--bad-soft);color:var(--bad)}
.pill.m{background:var(--b4);color:var(--mut)}
.count{font-size:13px;color:var(--mut);margin-left:auto;align-self:flex-end;padding-bottom:5px}
.exp{color:var(--mut);cursor:pointer;user-select:none;font-size:12px}
.exp a{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;
  border-radius:6px;color:var(--mut);text-decoration:none;font-size:14px}
.exp a:hover{background:var(--accent-soft);color:var(--ink)}
.exp a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
tr.sub td{background:var(--bg);font-size:13px;color:var(--mut)}
.null{color:var(--mut);font-style:italic;font-size:13px}
.tblwrap{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:9px}
.tblwrap table{min-width:820px}
.tblwrap th,.tblwrap td{white-space:nowrap}
.pager{display:flex;align-items:center;gap:14px;margin:8px 2px;font-size:13px;color:var(--mut)}
.pager a{color:var(--accent);text-decoration:none}
.pager a:hover{text-decoration:underline}
.pager .disabled{color:var(--line)}
.pager .showing{font-variant-numeric:tabular-nums}
/* matrix */
.mx td.d{background:var(--accent-soft);font-weight:600}
.mx td.z{color:var(--bad);font-weight:600}
/* runs screen - per-run funnels + drill picker, not in the mockup */
.run-funnels{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0}
.run-funnel{flex:1 1 260px;border:1px solid var(--line);border-radius:9px;
  padding:12px 14px;background:var(--bg)}
.run-picker{display:flex;align-items:flex-end;gap:9px;margin:10px 0}
/* chat */
.chat{background:var(--panel);border:1px solid var(--line);border-radius:9px;overflow:hidden}
.chat .head{padding:10px 15px;border-bottom:1px solid var(--line);font-size:13px;color:var(--mut)}
.chat .body{padding:15px}
.msg{margin-bottom:15px}
.msg .who{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);margin-bottom:5px}
.msg.you .bub{background:var(--accent-soft);border-radius:8px;padding:9px 12px;font-size:14px;display:inline-block}
.step{border-left:2px solid var(--line);padding-left:13px;margin:10px 0}
.step .t{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);margin-bottom:5px}
.narr{font-size:14px;max-width:74ch}
.ctx{font-size:13px;color:var(--mut);margin:0 0 4px}
pre.ctx{background:var(--code);border:1px solid var(--line);border-radius:6px;
  padding:9px 12px;font-size:13px;line-height:1.5;margin:0 0 12px}
.ask{display:flex;gap:9px;padding:12px 15px;border-top:1px solid var(--line);background:var(--bg)}
.ask input{flex:1;font:inherit;font-size:14px;padding:8px 11px;border-radius:7px;
  border:1px solid var(--line);background:var(--panel);color:var(--ink)}
.ask button{font:inherit;font-size:14px;padding:8px 16px;border-radius:7px;border:0;
  background:var(--accent);color:var(--panel);cursor:pointer;font-weight:600}
.note{font-size:13px;color:var(--mut);margin-top:9px}
/* review console (R03-R11): three planes, same token palette throughout -
   ground, elevation and a label are what separate the queue (recessed), the
   evidence panel (raised) and the decision deck (lifted out entirely). */
.cols{display:grid;grid-template-columns:340px minmax(0,1fr);gap:22px;align-items:start;margin:14px 0 0}
.cols:has(> .queue:not([open])){grid-template-columns:46px minmax(0,1fr);gap:16px}
@media (max-width:960px){.cols,.cols:has(> .queue:not([open])){grid-template-columns:1fr;gap:20px}}
.region{border:1px solid var(--line);border-radius:11px;overflow:hidden}
details.region{border-top:1px solid var(--line);padding:0}
.region>.rh{display:flex;align-items:baseline;gap:9px;padding:10px 15px;
  border-bottom:1px solid var(--line);position:sticky;top:0;z-index:2}
summary.rh{cursor:pointer;list-style:none}
summary.rh::-webkit-details-marker{display:none}
summary.rh::after{content:"\2039";margin-left:9px;font-size:17px;line-height:1;color:var(--mut);display:inline-block}
.queue:not([open])>summary.rh::after{content:"\203a"}
summary.rh:hover::after{color:var(--accent)}
summary.rh:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
.region>.rh .t{font-size:11px;font-weight:700;letter-spacing:.13em;text-transform:uppercase}
.region>.rh .c{font-size:12px;color:var(--mut);margin-left:auto;font-variant-numeric:tabular-nums}
.region>.rb{padding:14px 15px}
.region.queue{background:var(--code);box-shadow:inset 0 2px 6px var(--line)}
.region.queue>.rh{background:var(--b4);border-bottom-color:var(--b3)}
.region.queue>.rh .t{color:var(--mut)}
.queue:not([open])>summary.rh{flex-direction:column;align-items:center;gap:12px;
  padding:12px 6px;writing-mode:vertical-rl;height:100%;border-bottom:0}
.queue:not([open])>summary.rh .t{letter-spacing:.19em}
.queue:not([open])>summary.rh .c{margin-left:0;font-weight:600;color:var(--ink)}
.queue:not([open])>summary.rh::after{writing-mode:horizontal-tb;margin:0}
.queue:not([open]){min-height:220px}
.region.evidence{background:var(--panel);box-shadow:0 2px 10px var(--line)}
.region.evidence>.rh{background:var(--accent-soft);border-bottom-color:var(--b3)}
.region.evidence>.rh .t{color:var(--accent)}
.region.queue .grp{border:0;border-radius:7px;background:transparent;margin:0;
  padding:11px 12px;border-bottom:1px solid var(--line)}
.region.queue .grp:last-child{border-bottom:0}
.region.queue h3{margin:16px 0 2px;padding:0 12px;font-size:13px}
.region.queue h3:first-child{margin-top:0}
.region.queue .caveat{margin:8px 12px}
.qtabs{display:flex;gap:8px;margin:0 0 12px}
.qtab{border:1px solid var(--line);background:var(--panel);border-radius:7px;padding:8px 12px;
  font-size:13px;color:var(--mut);flex:1;text-align:left}
.qtab .n{display:block;font-size:20px;font-weight:600;letter-spacing:-.02em;
  font-variant-numeric:tabular-nums;line-height:1.2;color:var(--ink)}
.grp{border:1px solid var(--line);border-radius:8px;background:var(--panel);padding:10px 12px;margin-bottom:8px}
.grp .hd{display:flex;justify-content:space-between;gap:10px;align-items:baseline}
.grp .hd a{color:inherit;text-decoration:none}
.grp .n{font-size:17px;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.grp .q{font-size:12.5px;color:var(--mut);margin-top:3px;line-height:1.45}
.grp .meta{margin-top:6px;display:flex;gap:5px;flex-wrap:wrap}
details.stage{display:block;padding:0;border-bottom:0;
  border:1px solid var(--line);border-radius:8px;margin:0 0 8px;background:var(--bg);overflow:hidden}
.stage>.sh{display:flex;gap:10px;align-items:center;padding:9px 13px;border-bottom:1px solid var(--line);
  background:var(--bg);font-size:13px}
.stage>.sh .num{width:19px;height:19px;border-radius:50%;background:var(--b4);color:var(--mut);
  font-size:11px;font-weight:700;display:grid;place-items:center;flex:none}
.stage>.sb{padding:11px 13px}
.stage .name{font-weight:600}
.stage .gist{color:var(--mut);font-size:12.5px;margin-left:auto;text-align:right}
.panel .port{font-size:12.5px;color:var(--mut);padding:3px 0}
.card.discriminating{border-color:var(--accent);background:var(--bg)}
.deck{position:sticky;bottom:0;z-index:4;margin:22px 0 0;
  border-top:3px solid var(--accent);border-radius:11px 11px 0 0;
  background:var(--panel);box-shadow:0 -6px 18px var(--line)}
.deck>.rh{display:flex;align-items:baseline;gap:9px;padding:9px 17px;
  background:var(--accent);border-radius:8px 8px 0 0}
.deck>.rh .t{font-size:11px;font-weight:700;letter-spacing:.13em;text-transform:uppercase;color:var(--panel)}
.deck>.rh .c{font-size:12px;color:var(--accent-soft);margin-left:auto}
.dec{padding:14px 17px 17px}
.opts{display:flex;gap:14px;flex-wrap:wrap;margin:2px 0 8px}
.opts label{display:flex;gap:5px;align-items:center;font-size:13.5px}
.scope{display:flex;gap:14px;font-size:12.5px;color:var(--mut);margin:2px 0 8px;flex-wrap:wrap}
.scope label{display:flex;gap:5px;align-items:center}
.recheck{margin:10px 0}
.btn{border:1px solid var(--line);background:var(--bg);color:var(--ink);border-radius:7px;
  padding:8px 15px;font-size:13.5px;cursor:pointer;font-weight:600;font-family:inherit}
.btn:hover{border-color:var(--b3)}
.btn.save{background:var(--accent);color:var(--panel);border-color:var(--accent)}
.btn[disabled]{opacity:.5;cursor:not-allowed}
textarea{width:100%;min-height:58px;border:1px solid var(--line);border-radius:7px;background:var(--bg);
  color:var(--ink);padding:9px 11px;font:13.5px/1.5 inherit;resize:vertical;margin-top:6px}
.foot{color:var(--mut);font-size:12.5px}
.foot b{color:var(--ink)}
/* RV34: a pending navigation dims the outgoing page (still readable, marked
   stale) and puts a small spinner on the exact control that was activated -
   both classes are added by _NAV_PENDING_SCRIPT on click/submit and are
   never present in server-rendered markup, so no route ever emits them
   (see _CSS_COVERAGE_EXEMPT, the test file's own coverage exemption set). */
body.nav-pending>.wrap{opacity:.5;transition:opacity .15s;pointer-events:none}
body.nav-pending header.top{opacity:.7;transition:opacity .15s}
.activating{position:relative;pointer-events:none}
.activating::after{content:"";display:inline-block;width:.85em;height:.85em;margin-left:.45em;
  border:2px solid currentColor;border-right-color:transparent;border-radius:50%;
  vertical-align:-2px;animation:nav-spin .6s linear infinite}
@keyframes nav-spin{to{transform:rotate(360deg)}}
"""

# RV34: progressive enhancement only - every link is a plain `<a href>` and
# every form a plain GET/POST, so with scripting unavailable this script
# simply never runs and nothing changes (AC3). With it: a delegated click/
# submit listener (capture phase, so it always sees the event before any
# per-page code) marks the activated control and the whole page as pending
# BEFORE the browser starts the actual navigation, and disables the
# submitting form's own buttons so a second click can't queue a second slow
# request (AC2). `pageshow` clears both classes on arrival - covers both a
# normal fresh render (which never has them to begin with) and a bfcache
# restore of a page that was left mid-navigation (AC4). No preventDefault
# anywhere: the real navigation this was layered on top of is untouched.
_NAV_PENDING_SCRIPT = """<script>
(function(){
  function isPlainClick(e){
    return e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;
  }
  document.addEventListener("click", function(e){
    var a = e.target.closest("a[href]");
    if (!a || e.defaultPrevented || !isPlainClick(e)) return;
    if (a.target && a.target !== "" && a.target !== "_self") return;
    document.body.classList.add("nav-pending");
    a.classList.add("activating");
  }, true);
  document.addEventListener("submit", function(e){
    var form = e.target;
    if (e.defaultPrevented) return;
    document.body.classList.add("nav-pending");
    form.classList.add("activating");
    var controls = form.querySelectorAll("button, input[type=submit]");
    for (var i = 0; i < controls.length; i++) controls[i].disabled = true;
  }, true);
  window.addEventListener("pageshow", function(){
    document.body.classList.remove("nav-pending");
    var stuck = document.querySelectorAll(".activating");
    for (var i = 0; i < stuck.length; i++) stuck[i].classList.remove("activating");
  });
})();
</script>"""


class MissingDatabaseError(Exception):
    def __init__(self, db_path):
        super().__init__(db_path)
        self.db_path = db_path


class StaleMaterialisationError(Exception):
    """`inventory` is missing or is still a VIEW (a database built before
    D18's load.py) - every render path here now assumes the materialised
    TABLE exists, and querying the un-materialised recursive view instead
    is exactly the 9-minute GET / hang D18 measured. Caught at server
    start-up, not discovered by a render path timing out."""

    def __init__(self, db_path):
        super().__init__(db_path)
        self.db_path = db_path


def _materialised_tables_are_current(db_path):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT type FROM sqlite_master WHERE name='inventory'"
        ).fetchone()
        return row is not None and row[0] == "table"
    finally:
        conn.close()


def _listed_checksum_count(snapshots_root, snapshot):
    """Lines in that snapshot's own SHA256SUMS file, or None if it has none
    to read - D36: the loader only ever verifies `load._CORE_STAGE_FILES`
    (5 files), while a real manifest can list 9-10 (extra artefacts this
    layer has no reason to hash), so 'N verified' alone overstates coverage.
    Read straight from disk (never re-hashed here) - a missing/unreadable
    file simply yields no note, never an error."""
    path = os.path.join(snapshots_root or load.SNAPSHOTS_ROOT, snapshot, "SHA256SUMS")
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return sum(1 for line in f if line.strip())


def banner_data(db_path, snapshots_root=None, conn=None):
    """Which snapshots the live DB has loaded, which the snapshot root on
    disk has but the DB doesn't (split into "excluded for a known, recorded
    reason" - D19 - versus genuinely unexplained), and each loaded
    snapshot's SHA256SUMS status - never a single green tick, always the
    not-verifiable and mismatched ones named, and the coverage caveat when a
    manifest lists more files than the 5 this loader ever checks.

    `conn`, if given, is used as-is and never closed (D44: the server's own
    per-thread cached connection); when omitted (every existing direct
    caller/test) a connection is opened and closed here exactly as before."""
    owns_conn = conn is None
    conn = conn if conn is not None else load_readonly_connection(db_path)
    try:
        loaded = sorted(r[0] for r in conn.execute("SELECT DISTINCT snapshot FROM seed"))
        statuses = {}
        for snap, status in conn.execute("SELECT snapshot, status FROM provenance WHERE kind='checksum'"):
            statuses.setdefault(snap, set()).add(status)
        try:
            excluded = dict(conn.execute("SELECT snapshot, reason FROM load_exclusions"))
        except sqlite3.OperationalError:
            # A database written before D19 has no load_exclusions table -
            # that's simply zero recorded exclusions, not an error.
            excluded = {}
    finally:
        if owns_conn:
            conn.close()

    on_disk = load.discover_snapshot_ids(snapshots_root or load.SNAPSHOTS_ROOT)
    not_loaded = [s for s in on_disk if s not in loaded and s not in excluded]
    total = len(set(on_disk) | set(loaded)) if on_disk else len(loaded)

    # D36: a status SET of {"verified", "mismatch"} matched neither list
    # below and vanished from the banner entirely - `mismatch` is now its
    # own bucket, checked first so a snapshot carrying any mismatch is never
    # also counted as "not verifiable".
    mismatch = [s for s in loaded if "mismatch" in statuses.get(s, set())]
    verified = [s for s in loaded if statuses.get(s) == {"verified"}]
    not_verifiable = [
        s for s in loaded if s not in mismatch and "not_verifiable" in statuses.get(s, set())
    ]

    core_file_count = len(load._CORE_STAGE_FILES)
    partial_checksum_coverage = {}
    for snapshot in loaded:
        listed = _listed_checksum_count(snapshots_root, snapshot)
        if listed is not None and listed > core_file_count:
            partial_checksum_coverage[snapshot] = (core_file_count, listed)

    return {
        "loaded": loaded,
        "total": total,
        "not_loaded": not_loaded,
        "excluded": excluded,
        "verified": verified,
        "not_verifiable": not_verifiable,
        "mismatch": mismatch,
        "partial_checksum_coverage": partial_checksum_coverage,
    }


def load_readonly_connection(db_path):
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)


def render_banner(data):
    loaded, total = data["loaded"], data["total"]
    parts = [f"<b>{len(loaded)} of {total} snapshots loaded</b>"]
    if loaded:
        parts.append(" &mdash; " + " &middot; ".join(html.escape(s) for s in loaded) + ".")
    if data["not_loaded"]:
        names = ", ".join(html.escape(s) for s in data["not_loaded"])
        parts.append(
            f" <b>Not loaded:</b> {names}, so every denominator here means "
            f"{len(loaded)} of {total}."
        )
    if data["excluded"]:
        reasons = "; ".join(
            f"{html.escape(s)} &mdash; {html.escape(r)}" for s, r in sorted(data["excluded"].items())
        )
        # D36: this branch shadowed the only place the "N of M" consequence
        # sentence was written - if every missing snapshot happens to be
        # excluded (rather than merely unexplained), `not_loaded` is empty
        # and the reader never saw the sentence at all.
        parts.append(
            f" <b>Excluded:</b> {reasons}, so every denominator here means "
            f"{len(loaded)} of {total}."
        )
    if data.get("mismatch"):
        names = ", ".join(html.escape(s) for s in data["mismatch"])
        parts.append(f" <b>Checksum mismatch:</b> {names}.")
    nv = data["not_verifiable"]
    if nv:
        names = ", ".join(html.escape(s) for s in nv)
        verb = "carries" if len(nv) == 1 else "carry"
        parts.append(
            f" SHA256SUMS: {len(data['verified'])} verified, {len(nv)} not "
            f"verifiable ({names} {verb} no sums file)."
        )
    elif loaded:
        parts.append(f" SHA256SUMS: {len(data['verified'])} verified.")
    partial = data.get("partial_checksum_coverage") or {}
    if partial:
        detail = "; ".join(
            f"{html.escape(s)}: {n} of {listed}" for s, (n, listed) in sorted(partial.items())
        )
        parts.append(
            " Only the loader's 5 core stage files are ever checked against "
            f"SHA256SUMS, not every line it lists &mdash; {detail}."
        )
    return "<div class=\"banner\">" + "".join(parts) + "</div>"


def render_page(active, banner_html, body_html):
    nav_html = "".join(
        f'<a href="/{key}" role="tab" aria-selected="{"true" if key == active else "false"}">{label}</a>'
        for key, label in NAV
    )
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>MCP census — dashboard</title>
<style>{_STYLE}</style></head><body data-tab="{html.escape(active)}">
<header class="top"><div class="wrap">
  <h1>MCP census — dashboard</h1>
  <p class="sub">Local read-only view over every frozen snapshot in snapshots/.</p>
  <nav role="tablist">{nav_html}</nav>
</div></header>
<div class="wrap">
{banner_html}
{body_html}
</div>
{_NAV_PENDING_SCRIPT}
</body></html>"""


_ROUTES = {
    "/": "funnel",
    "/funnel": "funnel",
    "/targets": "targets",
    "/runs": "runs",
    "/drill": "drill",
    "/review": "review",
    "/claimable": "claimable",
}

# RV14: read-only JSON siblings of the four extracted payloads (funnel/RV12,
# targets+runs+drilldown/RV13) - same 127.0.0.1-only process, no new
# listener. Kept as their own path->pane map (never merged into `_ROUTES`)
# because their allowed methods differ from their HTML namesake: `/drill`
# takes POST (the chat form), `/drill.json` never does - it has no form to
# submit, only a payload to read.
_JSON_ROUTES = {
    "/funnel.json": "funnel",
    "/targets.json": "targets",
    "/runs.json": "runs",
    "/drill.json": "drill",
}

# D110: every HTML route answers GET/HEAD; only /drill also takes POST (the
# chat form). Every JSON route answers GET/HEAD only. The 405 Allow header
# for any other method is derived from these maps rather than hardcoded, so
# it can never fall out of sync with what a route actually serves.
_METHODS_BY_ROUTE = {"drill": ("GET", "HEAD", "POST")}


def _allowed_methods(path):
    if path in _JSON_ROUTES:
        return ("GET", "HEAD")
    return _METHODS_BY_ROUTE.get(_ROUTES.get(path), ("GET", "HEAD"))


def _known_path(path):
    return path in _ROUTES or path in _JSON_ROUTES

# D27: mockup.html's #drill `.chat` panel - `.head` line, `.body` holding
# the transcript (empty until a turn has been asked), the `.ask` form, and
# the `.note` boundary paragraph outside the panel. A followup link
# (analysis/cards.py) points here with `?q=...&sql=...` and this renders
# that question already in the input box with the originating card's SQL
# shown as context above it - "pre-seeded", not auto-asked. The sql and
# snapshot hidden inputs live INSIDE the form (a prior bug placed the sql
# input outside it, where it belongs to no form and is never submitted) so
# a POST carries both the follow-up SQL context and the selected run.
def _chat_panel_html(question=None, sql_context=None, snapshot=None, transcript_html=""):
    context_html = ""
    hidden_sql = ""
    if sql_context:
        context_html = (
            '<p class="ctx">Following up on:</p>'
            f'<pre class="ctx">{html.escape(sql_context)}</pre>'
        )
        hidden_sql = f'<input type="hidden" name="sql" value="{html.escape(sql_context)}">'
    hidden_snapshot = f'<input type="hidden" name="snapshot" value="{html.escape(snapshot)}">' if snapshot else ""
    q_attr = f' value="{html.escape(question)}"' if question else ""
    return (
        '<div class="chat">'
        '<div class="head">Chat &mdash; writes SQL, the server runs it read-only, rows shown before '
        'any prose. Can also read this repo&#8217;s code and docs.</div>'
        f'<div class="body" id="chat-log">{transcript_html}</div>'
        f'{context_html}'
        '<form class="ask" id="chat-form" method="post" action="/drill">'
        f'<input name="q" placeholder="Ask about this run&#8230;"{q_attr}>'
        f'{hidden_sql}{hidden_snapshot}'
        '<button type="submit">Ask</button></form>'
        '</div>'
        '<p class="note">Every claim above is pinned to a query and any file read shown with it. The '
        'chat may not assert anything absent from the rows displayed, and may not issue a verdict on '
        'dark-state, resolution, RDAP or takeover &mdash; those stay deterministic and auditable.</p>'
    )


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # D58: a client that declares a Content-Length larger than the bytes it
    # actually sends (or that just goes silent mid-request) otherwise blocks
    # self.rfile.read() forever, pinning one thread per half-open connection.
    # socketserver.StreamRequestHandler.setup() applies this to the socket;
    # http.server.BaseHTTPRequestHandler.handle_one_request() already catches
    # the resulting TimeoutError and closes the connection cleanly.
    timeout = 30

    def log_message(self, fmt, *args):
        pass

    def __getattr__(self, name):
        # D110: BaseHTTPRequestHandler.handle_one_request() dispatches to
        # 'do_' + self.command and falls back to a bare 501 with no Allow
        # header when that attribute is missing - true for PUT, DELETE,
        # OPTIONS, TRACE, PATCH and any invented verb. Rather than writing a
        # do_X stub per method (and missing the next one), answer every
        # method this class has no real do_* for through the same 404/405
        # path GET and POST already use, with an Allow header derived from
        # _allowed_methods instead of a literal.
        if name.startswith("do_"):
            return self._reject_unsupported_method
        raise AttributeError(name)

    def _reject_unsupported_method(self):
        try:
            split = urlsplit(self.path)
            if not _known_path(split.path):
                self._send(404, "not found")
                return
            self._send(
                405, "method not allowed",
                extra_headers={"Allow": ", ".join(_allowed_methods(split.path))},
            )
        except Exception as exc:
            self._send_error(exc)

    def do_GET(self):
        try:
            if urlsplit(self.path).path in _JSON_ROUTES:
                status, body = self._build_json_get_response()
                self._send(status, body, content_type="application/json")
            else:
                status, body = self._build_get_response()
                self._send(status, body)
        except Exception as exc:
            self._send_error(exc)

    def do_HEAD(self):
        # D57: HEAD is mandatory for an HTTP/1.1 server (RFC 7231 SS4.3.2) -
        # with no do_HEAD, http.server's own dispatch falls through to
        # send_error(501). Same route logic as GET (including the page
        # cache), the body is simply never written to the wire.
        try:
            if urlsplit(self.path).path in _JSON_ROUTES:
                status, body = self._build_json_get_response()
                self._send(status, body, content_type="application/json", write_body=False)
            else:
                status, body = self._build_get_response()
                self._send(status, body, write_body=False)
        except Exception as exc:
            # D80: _send_error used to write its body unconditionally, so a
            # HEAD that hit a render exception got the equivalent GET's
            # headers (correct) plus a full error body (RFC 7231 SS4.3.2
            # violation) - the one path D57's do_HEAD didn't route through
            # its own write_body=False.
            self._send_error(exc, write_body=False)

    def _build_json_get_response(self):
        """RV14: the JSON sibling of `_build_get_response` - same page cache
        (keyed the same way, off `self.path`, which already differs from
        the HTML route's own path so the two can never collide), same
        `build_payload` call the HTML route's `render_body` uses, so the two
        can never compute a figure differently - only how each is finally
        serialised (JSON here, HTML there) differs."""
        split = urlsplit(self.path)
        tab = _JSON_ROUTES[split.path]
        # No JSON route's cache stamp needs a live connection (unlike
        # `/review`'s HTML page - see `_build_get_response`), so a cache hit
        # here never touches the database, same discipline
        # `test_unchanged_get_is_served_without_touching_the_database` pins
        # for the HTML routes.
        cache_key = self.server.cache_key(self.path)
        cached = self.server.cached_page(cache_key)
        if cached is not None:
            return 200, cached
        conn = self.server.get_conn()
        if tab == "targets":
            payload_ = targets.build_payload(conn, split.query, now=targets.census_now(conn))
        elif tab == "funnel":
            payload_ = funnel.build_payload(conn, watch_dir=self.server.watch_dir)
        elif tab == "runs":
            payload_ = runs.build_runs_payload(conn)
        else:  # drill
            params = dict(parse_qsl(split.query))
            snapshot, note = runs.resolve_snapshot(conn, params.get("snapshot"))
            payload_ = dict(runs.build_drilldown_payload(conn, snapshot))
            # D46's own rule, carried into the JSON payload: a `?snapshot=`
            # that names no loaded run still falls back to the latest one,
            # but must say so - the HTML route already renders this note
            # (server.py's do_GET), so a JSON-only consumer needs the same
            # fact rather than an unexplained silent substitution.
            payload_["note"] = note
        body = json.dumps(payload.to_jsonable(payload_))
        self.server.store_page(cache_key, body)
        return 200, body

    def _build_get_response(self):
        split = urlsplit(self.path)
        tab = _ROUTES.get(split.path)
        if tab is None:
            return 404, "not found"
        # R14: only the review route's key needs a live connection to check
        # currency (its cache stamp is a query, not a stat) - every other
        # route must still reach a cache hit without ever touching the DB
        # (test_unchanged_get_is_served_without_touching_the_database).
        conn = self.server.get_conn() if tab == "review" else None
        cache_key = self.server.cache_key(self.path, conn)
        cached = self.server.cached_page(cache_key)
        if cached is not None:
            return 200, cached
        if conn is None:
            conn = self.server.get_conn()
        data = banner_data(self.server.db_path, self.server.snapshots_root, conn=conn)
        if tab == "targets":
            # D30: never let this default to the wall clock - the census is
            # frozen, so the range filters must be anchored to the census's
            # own latest observation.
            body = targets.render_body(conn, split.query, now=targets.census_now(conn))
        elif tab == "funnel":
            body = funnel.render_body(conn, watch_dir=self.server.watch_dir)
        elif tab == "runs":
            body = runs.render_runs_body(conn)
        elif tab == "review":
            params = dict(parse_qsl(split.query))
            selected = (params["target"], params.get("host")) if params.get("target") else None
            body = review.render_body(
                self.server.runs_dir, selected=selected, decisions_db_path=self.server.db_path,
            )
        elif tab == "claimable":
            body = claimable.render_body(self.server.runs_dir, split.query)
        else:
            params = dict(parse_qsl(split.query))
            snapshot, note = runs.resolve_snapshot(conn, params.get("snapshot"))
            chat_html = _chat_panel_html(
                question=params.get("q"), sql_context=params.get("sql"), snapshot=snapshot,
            )
            picker_html = runs.render_run_picker_html(conn, selected=snapshot)
            body = runs.render_drilldown_body(
                conn, snapshot, extra_html=chat_html, note=note, picker_html=picker_html,
            )
        page = render_page(tab, render_banner(data), body)
        self.server.store_page(cache_key, page)
        return 200, page

    def do_POST(self):
        try:
            split = urlsplit(self.path)
            route = _ROUTES.get(split.path)
            if route is None:
                if split.path in _JSON_ROUTES:
                    # RV14: every JSON route is GET/HEAD only - no form to
                    # submit, so the route is known (405, not 404).
                    self._send(
                        405, "method not allowed",
                        extra_headers={"Allow": ", ".join(_allowed_methods(split.path))},
                    )
                    return
                self._send(404, "not found")
                return
            if route not in ("drill", "review"):
                # D57: this used to be a bare 404 - the route exists (GET
                # works on it), only the method doesn't, which is exactly
                # what 405 + Allow (RFC 7231 SS6.5.5) is for. D110: the
                # header must list every method the route really serves
                # (GET and HEAD, not just GET), so it is derived rather
                # than hardcoded.
                self._send(
                    405, "method not allowed",
                    extra_headers={"Allow": ", ".join(_allowed_methods(split.path))},
                )
                return
            raw_length = self.headers.get("Content-Length")
            try:
                length = int(raw_length) if raw_length is not None else 0
                if length < 0:
                    raise ValueError(raw_length)
            except ValueError:
                self._send(400, f"bad Content-Length: {raw_length!r}")
                return
            raw_body = self.rfile.read(length) if length else b""
            try:
                decoded_body = raw_body.decode("utf-8")
            except UnicodeDecodeError:
                self._send(400, "POST body is not valid UTF-8")
                return
            params = dict(parse_qsl(decoded_body))

            if route == "review":
                status, page = self._handle_review_post(params)
                self._send(status, page)
                return

            question = (params.get("q") or "").strip()
            sql_context = params.get("sql") or None

            conn = self.server.get_conn()
            data = banner_data(self.server.db_path, self.server.snapshots_root, conn=conn)
            snapshot, note = runs.resolve_snapshot(conn, params.get("snapshot"))
            transcript_html = ""
            if question:
                turn = chat.ask(question, db_path=self.server.db_path, run_fn=self.server.run_fn)
                transcript_html = chat.render_transcript_html(turn)
            chat_html = _chat_panel_html(
                sql_context=sql_context, snapshot=snapshot, transcript_html=transcript_html,
            )
            picker_html = runs.render_run_picker_html(conn, selected=snapshot)
            body = runs.render_drilldown_body(
                conn, snapshot, extra_html=chat_html, note=note, picker_html=picker_html,
            )
            page = render_page("drill", render_banner(data), body)
            self._send(200, page)
        except Exception as exc:
            self._send_error(exc)

    def _handle_review_post(self, params):
        """POST /review carries two distinct actions on one route, told
        apart by `action` (R07's decision form omits it - "decision" is
        the default so the existing form and every existing test keep
        working unchanged): "recheck" (R10) issues the one permitted live
        GET; anything else saves a decision."""
        if params.get("action") == "recheck":
            return self._handle_recheck_post(params)
        return self._handle_decision_post(params)

    def _handle_recheck_post(self, params):
        """R10: the console's one outbound action. One host, one GET,
        through the server's single persistent throttle - never issued
        while rendering a GET, never batched, never retried on failure."""
        target_id = params.get("target_id")
        host = params.get("host")
        if not target_id or not host:
            return 400, "a target and a host are required to re-check"

        rows = review.load_verdict_rows(self.server.runs_dir)
        if not any(r.get("target_id") == target_id and r.get("host") == host for r in rows):
            return 400, "no verdict row matches this target/host pair"

        checked_at = self.server.now_fn()
        try:
            result = recheck.recheck_host(
                host, decisions.configured_reviewer(),
                throttle=self.server.recheck_throttle, transport=self.server.recheck_transport,
            )
            outcome = {**result, "checked_at": checked_at}
        except recheck.RecheckError as exc:
            outcome = {"error": str(exc), "checked_at": checked_at}

        conn = self.server.get_conn()
        data = banner_data(self.server.db_path, self.server.snapshots_root, conn=conn)
        body = review.render_body(
            self.server.runs_dir, selected=(target_id, host), decisions_db_path=self.server.db_path,
            recheck_outcome=outcome,
        )
        page = render_page("review", render_banner(data), body)
        return 200, page

    def _handle_decision_post(self, params):
        """R07: POST /review saves one decision (or one per row in a
        group), server-side-enforced independent of the form - a crafted
        request bypassing the UI is refused exactly like a click would be.
        Never advances the queue: the response re-renders the SAME target
        that was posted for, now carrying its recorded decision."""
        target_id = params.get("target_id")
        host = params.get("host")
        verdict = params.get("decision")
        reason = params.get("reason") or ""
        scope = params.get("scope")

        if not target_id or verdict not in decisions.VALID_VERDICTS:
            return 400, "a target and one of confirmed/rejected/unknown are required"

        # R15: a host-NULL pair was never asked a question - refuse the
        # write even if the request bypasses the UI, which never renders a
        # control for one of these in the first place.
        if host is None:
            return 400, "this pair carries no dark hostname - there is no question to record a decision against"

        rows = review.load_verdict_rows(self.server.runs_dir)
        # R13: refuse a pair that matches no loaded verdict row, before
        # anything is written - a crafted request naming a nonexistent
        # pair must not create a decision with a NULL run id that R09's
        # staleness check can never resolve against.
        if not any(r.get("target_id") == target_id and r.get("host") == host for r in rows):
            return 400, "no verdict row matches this target/host pair"

        # R24: a group's members, computed BEFORE the scope default is
        # applied. A row that is its own single-member group has no scope
        # ambiguity to resolve, so an omitted scope still means "single" for
        # it; a row belonging to a real group of more than one must not
        # silently inherit that same default - that silent default was
        # exactly F14's bug, since it stood in for the one choice ("just
        # this row" vs "the whole group") the spec says must never be made
        # for the reviewer.
        group_pairs = review.group_members(rows, target_id, host)
        if scope not in ("single", "group"):
            if len(group_pairs) > 1:
                return 400, "this row belongs to a group of more than one - a scope (single or group) is required"
            scope = "single"

        pairs = group_pairs if scope == "group" else [(target_id, host)]

        reviewer = decisions.configured_reviewer()
        ts = self.server.now_fn()
        try:
            for pair_target, pair_host in pairs:
                row = next(
                    (r for r in rows if r.get("target_id") == pair_target and r.get("host") == pair_host),
                    None,
                )
                decisions.write_decision(
                    pair_target, pair_host, verdict, reason, reviewer, ts,
                    row.get("run_id") if row else None,
                    db_path=self.server.db_path,
                )
        except decisions.DecisionError as exc:
            return 400, html.escape(str(exc))

        conn = self.server.get_conn()
        data = banner_data(self.server.db_path, self.server.snapshots_root, conn=conn)
        body = review.render_body(
            self.server.runs_dir, selected=(target_id, host), decisions_db_path=self.server.db_path,
        )
        page = render_page("review", render_banner(data), body)
        return 200, page

    def _send(self, status, body, extra_headers=None, write_body=True, content_type="text/html; charset=utf-8"):
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        # HEAD (RFC 7231 SS4.3.2): identical headers to GET, body withheld.
        if write_body:
            self.wfile.write(encoded)

    def _error_body(self, exc):
        # A dashboard about honesty must not fail silently at the transport
        # layer (D29): every unhandled render exception becomes a named 500
        # page instead of a dropped keep-alive connection (HTTP 000 to a
        # client). Local-only tool (127.0.0.1 bind) - the exception text is
        # shown, not sanitised, because there is no untrusted audience.
        return (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            "<title>500 - dashboard error</title></head><body>"
            f"<h1>500 - {html.escape(type(exc).__name__)}</h1>"
            f"<p>{html.escape(str(exc))}</p></body></html>"
        )

    def _send_error(self, exc, write_body=True):
        self._send(500, self._error_body(exc), write_body=write_body)


class DashboardServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # D07: the port is a flag that must refuse to start, with a clear
    # message, if it's already taken. SO_REUSEADDR (the stdlib default)
    # would let a bind succeed over a socket still lingering in TIME_WAIT,
    # so a second server could start against a port the operator believes
    # is free. The cost - a killed server's port stays refused for roughly
    # a minute - is deliberate; see the EADDRINUSE handling in __main__.py.
    allow_reuse_address = False

    #: GET pages are cached until an input on disk changes; a reload of an
    #: unchanged census must not re-run the queries. Bounded so that the
    #: /targets filter space cannot grow it without limit.
    PAGE_CACHE_MAX = 64

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._thread_local = threading.local()
        self._page_cache = {}
        self._page_cache_lock = threading.Lock()

    def cache_key(self, path, conn=None):
        """Every GET route is a pure function of (path+query, DB, on-disk
        inputs the renderers read directly). Rendering `/` costs ~5s of CPU
        in 26 aggregate queries over a frozen 1.25GB census, so a browser
        reload used to burn that again for a byte-identical page. Returns
        a stamp of every one of those inputs alongside the path.

        An absent path is a STAMP VALUE, not a failure: a configured watch
        dir that does not exist is a state the funnel renders a reason for,
        and treating it as unstampable disabled the cache outright.

        ponytail: directory mtime catches snapshots/watch files being added
        or removed, not one being edited in place. Reload the census (which
        rewrites the DB) or restart the server if that matters.

        R14: the db_path stat above is NOT sufficient to catch a recorded
        review decision. `decisions.write_decision` commits under WAL, but
        `get_conn`'s per-thread reader (D44) is held open for the server's
        whole life, so it is never the last connection closed and a
        checkpoint never runs - the main file's mtime/size never move. Only
        `/review` renders decision state, so only its key gains a second,
        independent stamp: `review_decision`'s own monotonic row id high
        watermark, read fresh through `conn` on every call. Every other
        route's stamp is untouched, so a decision write cannot evict their
        cached pages."""
        stamps = []
        for target in (self.db_path, self.snapshots_root, self.watch_dir, self.runs_dir):
            if target is None:
                stamps.append("unconfigured")
                continue
            try:
                st = os.stat(target)
            except OSError:
                stamps.append("absent")
                continue
            stamps.append((st.st_mtime_ns, st.st_size))
        review_stamp = None
        if conn is not None and path.startswith("/review"):
            review_stamp = decisions.decision_store_stamp(conn)
        return (path, tuple(stamps), review_stamp)

    def cached_page(self, key):
        if key is None:
            return None
        with self._page_cache_lock:
            return self._page_cache.get(key)

    def store_page(self, key, page):
        if key is None:
            return
        with self._page_cache_lock:
            # A new stamp means every entry under the old one is dead, so
            # drop them rather than let stale keys occupy the budget.
            self._page_cache = {
                k: v for k, v in self._page_cache.items() if k[1] == key[1]
            }
            while len(self._page_cache) >= self.PAGE_CACHE_MAX:
                del self._page_cache[next(iter(self._page_cache))]
            self._page_cache[key] = page

    def get_conn(self):
        """D44: one read-only sqlite connection per request-handling thread,
        opened once and reused for the rest of that thread's requests -
        `ThreadingHTTPServer` gives every persistent (HTTP/1.1 keep-alive)
        client connection its own thread, so this is the natural cache
        boundary. Before this, every single GET/POST opened AND closed its
        own connection (twice, once for `banner_data` and once for the
        route body), discarding sqlite's own page cache on every request."""
        conn = getattr(self._thread_local, "conn", None)
        if conn is None:
            conn = load_readonly_connection(self.db_path)
            self._thread_local.conn = conn
        return conn


def make_server(port=DEFAULT_PORT, db_path=None, snapshots_root=None, watch_dir=None,
                run_fn=None, runs_dir=None, now_fn=None, recheck_transport=None):
    """Build (but do not start) the server. Binds 127.0.0.1 ONLY - there is
    no parameter to change the host, on purpose. `run_fn`, if given,
    replaces chat.py's subprocess call - the test seam that lets a test
    drive a real POST /drill without spawning the `claude` binary.
    `runs_dir` (R03) is the directory of pipeline run directories /review
    reads - same "not configured" vs "configured but empty" distinction as
    `watch_dir`, handled in review.discover_run_dirs rather than here.
    `now_fn` (R07), if given, replaces the wall clock a saved decision is
    timestamped with - the test seam that lets a decision-save test assert
    on a fixed `ts` instead of sleeping on real time. `recheck_transport`
    (R10), if given, replaces the real httpx transport the review
    console's one live GET is sent through - an `httpx.MockTransport` in
    tests, so R10's control never touches a real socket under pytest. The
    throttle itself (`analysis.recheck.HostRecheckThrottle`) is always
    real and always one instance for the server's whole life - a fresh
    throttle per request would defeat the point of it."""
    db_path = db_path or load.DB_PATH
    if not os.path.exists(db_path):
        raise MissingDatabaseError(db_path)
    if not _materialised_tables_are_current(db_path):
        raise StaleMaterialisationError(db_path)
    server = DashboardServer(("127.0.0.1", port), Handler)
    server.db_path = db_path
    server.snapshots_root = snapshots_root
    server.watch_dir = watch_dir
    server.runs_dir = runs_dir
    server.run_fn = run_fn
    server.now_fn = now_fn or _default_now
    server.recheck_transport = recheck_transport
    server.recheck_throttle = recheck.HostRecheckThrottle()
    return server


def serve(port=DEFAULT_PORT, db_path=None, snapshots_root=None, watch_dir=None, ready=None,
          run_fn=None, runs_dir=None, now_fn=None):
    """Blocking call: build the server and serve forever. `ready`, if given,
    is called with the bound server once it is listening - the test seam
    that lets a test hit a real ephemeral port without a race."""
    server = make_server(
        port, db_path, snapshots_root, watch_dir, run_fn=run_fn, runs_dir=runs_dir, now_fn=now_fn,
    )
    if ready is not None:
        ready(server)
    try:
        server.serve_forever()
    finally:
        server.server_close()
