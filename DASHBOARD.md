# The census dashboard — decisions, and what it is for

A single local dashboard over every frozen run in `snapshots/`, replacing the
per-snapshot static reports. Three screens: a **funnel** from seed to
takeoverable over the deduplicated union of all runs, a **filterable table** of
every probed target, and a **runs** screen with per-run composition, a
comparability-gated diff, and a per-run drilldown carrying an integrated chat
that can query the data and read this repo.

---

## Why this exists, and the failure it replaces

The previous layer produced one self-contained HTML file per snapshot. It was
correct and unreadable. Measured on `2026-08-13-shodan-censys-18085`:

- **24 headings, 23 tables, 26 collapsed `<details>`, zero `<h2>`** — completely
  flat, every card at identical visual weight, nothing ranked.
- **33 `<p>` blocks, and they are the SQL.** There is essentially no explanatory
  prose on the page.
- **13 of 24 headings lead with an internal topic code** — `T-A`, `T-C`, `T-E`,
  `T-F`, `T-G`, `T-H`, `T-I`, `T-J` — which mean nothing without
  `RUN-2026-08-13.md` open beside them.
- Headings name the **axis**, not the finding: *"Classification — mcp_state"*,
  *"Domain shape — PAAS_TENANT names by zone"*.

The user's verdict was *"drop the current report.py pages. I didn't manage to
understand anything from them."* That is accurate and the diagnosis is specific:
the rule **"attach the query to the number"** was implemented thoroughly, and the
rule **"say what the number means"** was never specified. The result is an audit
trail wearing a report's clothes.

**So this layer keeps the audit trail and adds the finding.** Every card leads
with what was found, in words, with the number in the heading. The SQL stays,
collapsed, underneath.

### The defect class both layers exist to catch

**A filter that is right on the data at hand, for a reason nobody wrote down.**
Every published correction this project has had to make is one of these, and they
are found by *re-derivation*, never by re-running — the first check you run
confirms you.

The tally at the time of writing, across two sessions and two peers:

| defect | published | actual |
|---|---|---|
| PaaS zone list read a **domain-takeover** list as an **app-hosting** list | 12 names / 0 open | 60 / 4 |
| `ABSENT_FROM_SEED_ZONES` hardcoded from one arm | `workers.dev` absent | 344 probed / 210 open |
| T-F evidence tiers counted per-source under a per-target heading | 1,770 / 563 / 133 = 2,466 | 1,426 / 554 / 133 = 2,113 |
| domain shape by distinct name | `CUSTOM_DOMAIN` 9,907 | 9,859 (sums to its own total) |
| takeover watcher selected only MCP-present names | 4 takeoverable | 18 (a name that does not resolve cannot be fingerprinted — **684 names excluded by construction, including 14 of the 16 ever judged takeoverable**) |
| this session: `243` body-confirmable candidates | presented as the population | one lane of it; three unstated filters, see below |
| this session: de-gating RDAP costs **22,502** lookups | presented as the cost | **zero** — nothing resolves under an unregistered apex |

The last two are mine, from this design session, and both were caught by someone
re-deriving rather than re-running. That is the mechanism this layer must
preserve, which is why the SQL never leaves the page.

---

## Division of labor

Agreed with the peer session **"running pipeline"**, and independently decided
the same way by both users:

| owner | scope |
|---|---|
| **running pipeline** | takeover checking — `darkhosts/stages/s4_takeover.py`, `watch.py`, `darkhosts/platforms.json` |
| **this branch** | results analysis — the dashboard, the loader, all measurement |

**No story on this branch edits `s4_takeover.py`, `watch.py` or `platforms.json`.**
If the dashboard needs a field, it goes upstream as a request. The dashboard
**reads** `watch/<date>.json` rather than recomputing any verdict.

---

## The shape

| decision | why |
|---|---|
| **A local server, not a static file.** `python -m analysis serve`, bound to `127.0.0.1`. | The chat needs a process, and "accessible to the data" means reaching DBs totalling ~900 MB, almost all of it captures. The table alone *could* be static (all 67,836 rows × 6 fields is 6.0 MB raw, **0.6 MB gzipped**) but the drilldown needs response bodies no static file can carry. |
| **stdlib only: `http.server` + `sqlite3` + `subprocess`.** | `requirements.txt` is `httpx` + `dnspython`; there is **no venv** and `python3` is a bare global pyenv. A new dependency turns every ralph story red until someone hand-installs it. **Net new dependencies: zero.** |
| **One database**, `analysis-db/census.sqlite`, with `snapshot` and `arm` columns. | The sqlite is a *derived cache*; the frozen, checksummed JSONs in `snapshots/` are the source of truth, so the cache is shaped for how it is queried. Per-snapshot files put the snapshot id in a *filename*, which SQL cannot join on, cap `ATTACH` at 10 databases, and force the chat to face N schemas. |
| **Dedup is a view, not a build step.** | `ROW_NUMBER() OVER (PARTITION BY host, port ORDER BY probe_at DESC, snapshot DESC)`. Measured on the real data: **65,675 rows in 0.455 s**, a group-by over it in 0.564 s. A materialised union can go stale against its inputs; a view cannot. |
| **`analysis-db/` is gitignored in the first commit**, along with a bare `snapshots`. | The output is full of real hostnames — same category as `data/` and `out/`. `snapshots/` **with a trailing slash does not match a symlink named `snapshots`**, so the bare name is required or `git add -A` commits the census symlink. |
| **Snapshot ids are discovered, never hardcoded.** | More arms freeze regularly. Nothing may need editing to read them. |
| **Every page states which snapshots are loaded.** | 08-10 is not currently loaded. A denominator must never silently mean "four of five". |

---

## The data model

### Union inventory

One row per probe target, deduplicated across every loaded run, **latest
observation wins**, with `sources` unioned across the runs that saw it.

Measured across the four loaded snapshots:

| | |
|---|---|
| rows across all runs | 67,836 |
| distinct `target_id` (`authority:port`) | **65,675** |
| targets seen in more than one run | 2,161 (**3.3%**) |
| distinct hostnames | **41,596** |

The runs are **near-disjoint populations, not repeated measurements**:
`08-16-censys-web` ∩ `08-17-web-delta` is **2 targets**, by construction — the
delta arm is precisely the names 08-16 did not have. That figure, and every
other per-run count on the Runs screen (the header, this overlap matrix, each
run's own funnel, the drilldown partition), is counted at the **`state`
grain** — every target a run actually probed — decided by D23, because `state`
is a strict superset of `seed` on every run measured: 19 `state` rows across
three runs (7 / 10 / 2) have no matching `seed` row at all, a redirect's final
host discovered mid-probe that the seed export never listed. Before D23 the
Runs screen's header printed the `seed` count while the drilldown partition
below it summed the `state` count, so three of four runs showed a header that
contradicted its own partition total (18,085 vs 18,092, 27,228 vs 27,238,
12,740 vs 12,742) — correct individually, contradictory together. One grain,
used everywhere, closes that gap; the 19 seed-less rows are now named on the
Runs screen rather than silently absorbed.

**Consequence, and it is the founding rule of this layer: a union is honest as an
inventory and dishonest as a rate.** `MCP_OPEN` is 32% of the 08-13 host arm and
43% of the registry arm; pooled, an "overall rate" is a weighted average of five
selection rules that moves when the next arm freezes, for reasons about seeding
rather than about the internet. **Absolute counts pooled; percentages only ever
within a single run.**

Second caveat carried on the funnel: 08-13 is IP-keyed and the web/registry arms
are hostname-keyed, so `1.2.3.4:443` and `mcp.foo.com:443` may be the same
physical server counted twice. 65,675 is a count of **probe targets**, never of
distinct servers.

### Grain: stored at `host:port`, displayed at `host`

Both pure grains are wrong, in opposite directions:

- **`host:port` inflates.** 19,667 of the 21,228 multi-port hostnames (93%) are
  exactly the `{80, 443}` pair, and **11,573 are MCP-positive on both ports** —
  one web service counted twice. For 93% of the inflation, collapsing is a
  *correction*, not a loss.
- **`host` deflates.** The other 1,561 multi-port hosts include **1,403 that are
  MCP-positive on more than one port** — 720 on two, 451 on three, and **97 hosts
  running MCP across 20 ports each**. Collapsing turns a box serving 20 endpoints
  into one row.

So: **store `host:port` (lossless), display `host` (41,596) by default**, with a
port-count column, port rows on expand, and the funnel header always printing
both numbers together so the 1.58× gap is never a mystery.

**IP-keyed rows are kept and flagged, never dropped.** 1,608 targets (all 08-13)
have no hostname to normalise to — zero aliases, and this layer has no network
path, so reverse DNS is not available and would not be permitted anyway. They
carry **1,072 MCP-positive results, 305 of them `MCP_OPEN`**. They render as
`kind=ip` and drop out of name-scoped views *with the reason printed*.

### Confidence and access are two axes, not one ladder

There is no confidence field in the data, and the obvious candidate does not
survive contact with the arms:

| arm | seed evidence tier | targets |
|---|---|---|
| 08-13 host | `low` / `medium` / `high` | 18,085 |
| 08-16 web | **none** — one flat string on all rows | 27,228 |
| 08-17 delta | **none** | 12,740 |
| 08-17 registry | `registry survey:` — the text after the colon is the **registry entry name**, not a tier | 9,764 |

A seed-tier axis covers **27.5%** of the inventory. `mcp_state` is the only
confidence-like value our own probe computes with identical logic on 100% of
rows — and `s3_classify.py` is **byte-identical across every run in the union**
(0 commits between the 08-13 and 08-17 run commits).

But `mcp_state` encodes two things at once. `MCP_AUTH_PROTECTED` is *stronger*
evidence than `MCP_OPEN_UNCONFIRMED` — it needs RFC 9728 metadata or a bearer
challenge on a located endpoint, where `MCP_OPEN_UNCONFIRMED` is an
`mcp-session-id` header on a 2xx with no handshake. And `MCP_OPEN` versus
`MCP_AUTH_PROTECTED` is not a confidence difference at all: both are equally
confirmed, one is reachable and one is gated. **Ranking them on one ladder is the
mixed-metric error this project has already published a correction for.**

```
mcp_confidence                                     hosts   targets
  CONFIRMED   MCP_OPEN, MCP_AUTH_PROTECTED,        23,383    32,983
              MCP_PRESENT_DISABLED
  PROBABLE    MCP_OPEN_UNCONFIRMED,                 1,620     3,648
              MCP_ENDPOINT_PROBE_FAILED
  INDICATED   MCP_PRESENT_UNREACHED                 5,427     9,427
  NONE        everything else                      11,166    19,617
                                                   ------    ------
                                                   41,596    65,675   both partitions sum exactly

access (MCP-positive targets)
  AUTH_GATED 19,046 · OPEN 14,274 · UNREACHED 12,605 · DISABLED 133
```

Raw `mcp_state` remains as the drill-down. Nothing is hidden behind a band.

### Dates

| field | rule | coverage |
|---|---|---|
| `last_seen_live` | probe reached HTTP → `max(captures.observed_at)` | **64,343 / 67,836 (94.9%)** |
| | not live, seed carries `observed_at` → that | **1,018** rows, 08-13 only |
| | otherwise → **NULL plus a reason code** | 2,475 rows |
| `last_seen_source` | `PROBE` / `SEED` / `NULL` — always present beside the date | 100% |

Branch on **`liveness == HTTP_OK`**, not on `mcp_state`: a host that answered
HTTP but was not MCP is still live, and most of the 19,617 `NONE`-confidence rows
are exactly that.

**Every record was observed — that is how it reached the seed. What is missing is
a timestamp on the observation**, for reasons that differ by arm and are not
interchangeable:

- `censys_web` (1,851 rows) — reason `SOURCE_HAS_NO_TIMESTAMP`. The manifest says
  it outright: *"a web-property aggregate bucket carries no scan timestamp, so
  every target's `observed_at` is null by construction"*. Null by construction,
  not by omission.
- `registry` (617 rows) — reason `SOURCE_IS_A_LISTING`. The observation is a
  *publication*, not a sighting; a registry can list a server that died a year
  ago or never ran. `last_seen_live` is not a defined concept for this arm and a
  date here would be a fabrication.

There is **no seed query time** to fall back to: `seed.harvest` on 08-16 is prose
about completeness, `seed_observation_window` is explicitly `{min: null, max:
null}` on all three arms, and the only date in reach is the freeze date.

### Takeover

Owned upstream. The dashboard **reads `watch/<date>.json`** (schema below) and
computes no verdict of its own.

```
{date, names_watched, dark, sources:{host:[snapshot,...]},
 takeoverable:[row], dark_not_takeoverable:[row]}
row = {host, resolution_status, rdap_status,
       verdict:{takeoverable, method, platform, confidence, review}}
```

Baseline at the time of writing: **30,989 watched → 869 dark → 18 takeoverable.**

**Coverage is the honest headline, not a candidate count.** RDAP has run on
**801 of 41,596 names — 1.9%**. For 98.1% of the inventory this project has no
registration data at all.

**The count is a single number, with provenance as a column and a filter**
(the user's decision, made against the contrary recommendation from both me and
the peer, and it stands). It carries a caveat at the point of display, because
the number overstates: `coppertruth.net` has been judged
`RDAP_UNREGISTERED`/high since 08-10 and is worth almost nothing — it entered the
seed as a **Shodan PTR label** on `193.38.34.174`, aliased with
`mcp.bovo.com.tr`, the name actually serving MCP there. It never resolved
forward. Registering it would intercept no client, because no client was ever
pointed at it. The peer is adding a provenance field
(`PUBLISHED_LISTING` / `CERT_OR_WEB_PROPERTY` / `SCANNER_PTR_LABEL` /
`CNAME_TARGET` / `UNKNOWN`, with `UNKNOWN` staying `UNKNOWN` rather than being
guessed) and a derived split of the takeoverable count by it, so the caveat cites
a live denominator instead of one worked example.

**RV20 amendment:** the "count is a single number, with provenance as a column and
a filter" plan above shipped, then was retired — see [RV20](#rv20--provenance-retired-as-a-dashboard-axis)
below. The count itself is unchanged; only `provenance` as a *dashboard* axis is gone,
replaced by a direct per-row source-set column.

---

## The screens

**The mockup is the approved design.** [`mockup.html`](mockup.html) at the repo root —
also published at <https://claude.ai/code/artifact/3b5c114b-1954-4225-adc2-74cf8e5c3e61> —
was approved by the user on 2026-08-18, before a line of the dashboard was written. Open it
before implementing any `D` story. Four screens: **Funnel** (`#funnel`), **Targets**
(`#targets`), **Runs** (`#runs`), **Drilldown & chat** (`#drill` — the single-run drilldown
and the chat share one screen, because the chat is that run's drill-down handle, not a
separate destination).

Every aggregate figure in it is measured from the four loaded snapshots and can be used as
an expected value. Every hostname in a table row is synthetic; `coppertruth.net` and
`demografix.proxy` are real and deliberate. It has no server, no queries and no data layer,
and its CSS is a sketch — it is the shape to reproduce, not code to copy. Where a story
requirement and the mockup disagree, the requirement wins and the deviation is recorded in
`progress.txt`.


### 1. Funnel — seed → confidence → live/dark → takeoverable

Absolute counts, per-run composition strip under each stage, both grains in the
header. The `live/dark` rung uses the **narrow** definition of dark
(`host_dark_reason` → `DANGLING_CNAME` / `NO_DNS`), which is the
takeover-relevant one and the only one with a live consumer; the wide definition
appears as a labelled second number (**619 vs 39 on 08-13, a 16× difference**),
never as the headline.

### 2. Targets table

One row per host (expandable to ports), filterable on `mcp_confidence`,
`access`, `last_seen_live` (+ `last_seen_source`), takeover verdict and
provenance, arm, snapshot, `domain_class`, PaaS zone. Every filter state is a
URL, so a view can be linked.

### 3. Runs — composition, diff, drilldown

**Composition** — which targets each run covered, overlaps, per-run funnels side
by side. Never summed into a trend: *arms are not versions*, and two snapshots
sharing an arm label can still be incomparable.

**Diff, gated on comparability.** A target enters the changed table only if the
probe **landed in both runs** (`layer_reached='http'` both times) **and at least
one probed path is common to both**. Everything else goes to a *not comparable*
bucket with the reason named. This is not fussiness — a state difference between
two runs has at least three causes and the record distinguishes none of them:

| `/mcp` outcome, run 1 → run 2 | n | reading |
|---|---|---|
| `(none, tcp)` → `401` | 13 | run 1's probe never reached HTTP — not comparable |
| `404` → `401` | 13 | plausibly a real deployment |
| `404` → `200` | 10 | plausibly real |
| `403/503/502` → `401` | 11 | transient or real, unknowable |

Of the 116 `NOT_MCP_UNVERIFIED → MCP_AUTH_PROTECTED` transitions, **114 probed a
different set of paths in the two runs**. Ungated, this table publishes
measurement artefacts as findings.

A separate treatment for **retracted verdicts**: `demografix.proxy` was
`RDAP_UNREGISTERED`/high in 08-10 and is `INCONCLUSIVE` today because `.proxy` is
not a delegated TLD and `rdap.lookup` stopped guessing. That is a change in
*judgement under identical evidence* — a code fix, not a world change — and the
comparability gate does not cover it.

**Drilldown + chat.**

### Card style

Findings-led, with question-led follow-ups.

- Heading states the **finding, with its number in it** — not the axis.
- One sentence of what it means, in plain words.
- The table.
- The SQL, collapsed.
- **Follow-up questions**, each a link that opens the chat pre-seeded with it.
- Real `h2`/`h3` hierarchy, sections ranked by importance.
- **Internal topic codes never appear in visible text.** They may persist as
  anchor ids for traceability.
- Enum values get a human gloss on first use.

The worked example that proves the follow-up mechanism earns its place — *"how
come 2,113 `NOT_MCP_UNVERIFIED` appear in the seed in the first place?"*:

> Because a scanner saw an MCP **marker**, not an MCP **server**. Highest tier
> per target: low 1,426 / medium 554 / high 133, summing exactly to 2,113. The
> markers: 658 "modelcontextprotocol in response body" (a string on a page —
> could be documentation or a JS bundle), 727 CORS headers merely *advertising*
> that `mcp-session-id` would be accepted, 543 a banner session-id leak.
>
> And the residue that matters: **133 had HIGH evidence — Censys typed them
> `endpoint_type=MCP` — and all 133 answered HTTP.** Alive, located by a scanner,
> six paths probed, nothing found. Since the seed carries `censys_mcp_endpoint`
> in `meta`, the next question is whether the path Censys knew was among the six
> we tried.

A real finding was sitting inside the most boring bucket on the old page.

---

## The chat

**Model writes SQL; the server executes it.** The model never touches a shell.

1. Model receives the schema and the question, and emits SQL.
2. Server runs it on a `mode=ro` connection — sqlite's own read-only URI, so a
   write fails natively and there is no bespoke keyword blocklist to sneak past —
   with a row LIMIT.
3. The rows are shown to the user.
4. The model narrates **only what those rows contain**.

Every sentence is pinned to a query you can see, copy and re-run. That is rule 1
of this layer applied to the chat, and it is what keeps the LLM a narrator rather
than a decider.

**Plus read-only filesystem access to this repo**, because most of this design
session's answers came from reading `s3_classify.py` and `platforms.py`, not from
querying. Server-mediated, scoped to the repo root, denying `.env*` and any path
escaping the root, with a size cap.

Invocation: `claude -p <prompt> --model sonnet --output-format json`, whose
envelope carries `result` as a string of JSON. **Do not build on the model
returning parseable JSON** — stage 5 uses exactly this path and fails on 100% of
records (1,025 of 1,025 in 08-16) with `could not parse LLM output after retry`,
while the envelope itself is fine. Extract defensively.

Cost floor: a trivial call measured at **$0.08**, driven by ~37k tokens of cached
system-prompt overhead per invocation. Every chat turn carries it.

**D28 decision: `snapshots/` stays out of scope for `fs_read`.** Admitting it
would let the chat splice frozen census files into an off-box `claude -p` call,
for a `MANIFEST.json` / `SHA256SUMS` / `RUN-*.md` provenance need that is real
but not urgent enough to widen the read boundary. A future story can add the
checksummed manifests as an explicit, narrowly-scoped exception if that need
becomes pressing.

*Amended 2026-08-25, when this branch landed on mainline.* The decision above
was originally enforced by nothing but a fact about the disk: in the dashboard's
own repo `snapshots/` was a **symlink** to `/data/dev/dark-mcp-hosts/snapshots`,
so `resolve()` put it outside `REPO_ROOT` and containment refused it for free.
The dashboard now lives in the repo that symlink pointed at. `snapshots/` is an
ordinary directory inside the root, containment has nothing to say about it, and
`fs_read` served it — the test guarding this was the one failure in an otherwise
green 1,723-test suite, and it failed for the right reason.

The rule is now in `_DENIED_DIRS`, together with `runs/`, `watch/` and
`acquire/`, which were never denied at all and are the same category: gitignored
because they hold real host identifiers. The denied set is now exactly that
category, and a test pins it to a written-out list so adding a directory to
`.gitignore` for this reason without adding it here fails loudly.

---

## Boundaries — do not violate these to make a story pass

- **Detection only.** This layer has **no network path at all**. It opens no
  socket to any target, resolver or registry. `test_no_network_at_import` and
  `test_detection_only` keep applying unchanged.
- **Never provision to confirm.** `CLAUDE.md`: *"NEVER register, claim, purchase,
  or provision any domain, bucket, app, or provider resource — not even in a test
  to 'confirm' a finding."* This came up concretely — the only way to observe
  what an unclaimed `zeabur.app` / `koyeb.app` slot returns is to claim one and
  release it. Both sessions ruled it out pre-emptively; **nobody proposed it**,
  and it should be refused on sight rather than re-argued.
- **Snapshots are immutable.** `a-w` including the directory, and `SHA256SUMS`
  must keep verifying. The only path ever opened for writing is under
  `analysis-db/`.
- **The LLM is a narrator, never a decider.**
- **A table that claims to partition must sum to its denominator, or the render
  fails** — loudly, naming the table and the gap.
- **The query is attached to the number**, always, in a collapsed `<details>`.
- **Absent-by-construction must never render as a measured zero or an `UNKNOWN`
  bar.** Availability is a property of the **column × arm**, not the arm alone.
  This is how a scope limit gets read as a finding, and it is what the
  `workers.dev` correction was for.

---

## Testing

Offline, against fixtures under `tests/fixtures/`. `snapshots/` is gitignored and
machine-local, so the real census cannot be test data. A test that makes a live
network call, spawns `claude`, or sleeps on real time is a defect — inject the
DB path, the LLM function and the clock.

**The derivations are tested as values, not as HTML.** The previous layer's
tests pinned the T-J cohort predicate — which needed two independent derivations
and a disagreement to get right — by asserting a label string appeared in
rendered HTML. Of ~142 analysis tests, roughly 125 assert on markup and ~17 on
numbers. When the derivations are ported here, **the value assertions come with
them and the HTML assertions do not.**

---

## Upstream dependencies

Neither blocks this branch; both improve it when they land.

| from | what | status |
|---|---|---|
| running pipeline | `checked_at` per record in `04_verdicts.json` and `watch/<date>.json` | in progress |
| running pipeline | `provenance` field + takeoverable count split by it | agreed |
| running pipeline | stage 4 de-gated (`host_dark_reason` excludes the classic subdomain takeover — 243 body-confirmable names skipped against 2 evaluated) | decided upstream |
| running pipeline | `platforms.json` refresh — 10 of 24 uncovered zones landed as `confirmation='manual'`; `icontainer.run` deliberately left uncovered rather than misattributed | partly landed (`a210969`) |
| running pipeline | `s4_takeover._provenance`: remove the dead `kind=='ip'` SCANNER_PTR_LABEL branch (0/5 frozen snapshots ever reach it) and correct its docstring's motivating example (coppertruth.net/mcp.bovo.com.tr both land in UNKNOWN today, not SCANNER_PTR_LABEL); consider adopting the cert-CN/`shodan_ptr` signal this branch (RV22, `derivations.scanner_ptr_label_candidates`) measured as a working replacement | requested (RV22) |

---

## D35 — five spec conflicts, decided

D21 shipped five places where the prd, the mockup and the rendered code disagreed and an
implementer had silently picked one side. Each is a decision now, not a guess:

1. **The counts-not-rates caveat's own worked example.** D08 requires the caveat to cite
   "MCP_OPEN is 32% of the host arm against 43% of the registry arm"; the acceptance
   criterion separately requires no percentage anywhere in the funnel. Those are not
   actually in tension — 32%/43% are per-arm rates, never pooled across arms — but the
   implementation resolved the tension by banning every `%` outright, which satisfied the
   letter of the ban and deleted the evidence the caveat exists to carry. Fixed: the caveat
   now renders a **computed** per-arm `MCP_OPEN` rate (`funnel.mcp_open_rate_by_arm`, over
   `inventory_derived` — never the raw `state` table, which D18's own guard forbids
   `render_body` from scanning directly), picking the highest- and lowest-rate loaded arms
   so the sentence reads differently on a different snapshot set, exactly as the real
   32/43 pair does. The guard (`funnel._assert_no_pooled_percentage`) was narrowed from "no
   `%` anywhere" to "no `%` outside the named per-arm/per-run patterns" — it still raises on
   an actual pooled rate.
   **D43 correction:** that last sentence was false as shipped. The per-arm pattern was
   `[\d.]+% of the [^<]+? arm`, which matches *any* text ending in the word "arm" — "MCP_OPEN
   is 32.0% of the pooled census across every arm" passed it clean, because an arm name was
   never required to be a single token. Fixed by anchoring to `\w+ arm` (an arm name is
   always one word); the guard also only ever scanned the stage card, never the findings
   section below it, so a pooled rate landing there was invisible to it — now scanned too.
   Both are covered by `test_pooled_percentage_guard_rejects_the_documented_pooled_phrasing`
   and `test_pooled_percentage_guard_runs_over_the_findings_section_too`.
2. **The fifth takeover state.** The mockup renders `not dark` for three live-host rows;
   D09's own prose enumerated four states and the code matched the prd, so every live host
   with no stage-4 verdict read `never checked` — telling the reader the pipeline had
   skipped it, when it was correctly never in scope (38,619 rows on the real census). Fixed:
   `not_dark` is a fifth `takeover_code`, gated on the **wide** dark definition
   (`NO_DNS`/`DANGLING_CNAME`/`DEAD_A_RECORD` — the same list `retractions.py` reads
   `verdicts.resolution_status` against, because that is the actual subset stage 4 ever
   judges), not the funnel's narrow one — a host that is wide-dark but not narrow-dark
   (`DEAD_A_RECORD`) still carries its real verdict rather than being swallowed into
   `not_dark`. D09's requirement text is amended to name five states.
3. **The diff card's heading.** The mockup's own sketch reads "N targets changed state ...
   but only M of them are comparable at all" — asserting, for the full N, exactly the claim
   the comparability gate exists to withhold. The tfoot label ("Seen in both runs, state
   differs") was already honest; the heading was not. Fixed: the heading now says N targets
   **show a different `mcp_state`**, and only M of them are comparable — a factual claim
   (states differ) is never conflated with a judged one (states changed). D12's requirement
   text is amended: match the mockup's structure and column set, not its heading's literal
   wording.
4. **The per-source breakdown.** `runs.py`'s per-run funnel prints each source's target
   count joined by `·`, which reads as a partition of that run's total — it isn't one: a
   name listed by more than one source counts once per source, and on the real census the
   registry arm's sources sum to 13,953 against a stated 9,764 targets. Fixed: the line now
   says outright that it is "not a partition — a target may be listed by more than one",
   and prints the sum beside the run's own target total, so the gap is a number on the page
   rather than a fact a reader has to already know.
5. **The drill footer's percentage total.** The mockup's sketch hardcodes a tfoot `100%`
   that doesn't even match its own rounded per-row percentages (they sum to 99.9, not
   100.0). The shipped renderer (`cards.py`'s `PartitionSpec` tfoot) never grew a
   percentage-total cell in the first place — it sums only the `targets` column — so there
   is no hardcoded literal to fix. Decision: **omit**, one of the two options this story's
   own requirement offered ("compute the percentage total and show the rounding, or omit
   the 100%"). Computing a true rounded sum was rejected as an unrequested addition to a
   footer that already reports the one number (`Total`) the partition guard exists to
   check.

---

## D53 — one composition strip, not five

D08 required "each stage carries a per-run composition strip"; mockup.html carries
exactly one, on the "Seeded & probed" rung. The shipped renderer reused the same
`composition_html` string — always summing to the header's whole-union `probe_targets`
— under all five rungs, including ones with their own much smaller, differently-scoped
number: the dark rung's headline read "615 hostnames dark · 797 probe targets" with the
same 65,659-wide segmented bar sitting underneath it, visually decomposing a total 82x
larger than the number above it. A bar graphic reads as a partition of the number it sits
under regardless of what the accompanying prose says, so this was a second instance of
the same defect class DASHBOARD.md exists to catch — a figure computed over one
population and displayed against another.

Fixed: the strip renders once, on the seed rung, where its total legitimately equals the
rung's own number. Every other rung carries a one-line cross-reference
(`_COMPOSITION_XREF` in `analysis/funnel.py`) back to it instead of a repeated copy of the
bar or of D40's ~100-word disclaimer. D08's requirement is amended in `prd.json` to match.
A regression test (`tests/test_analysis_presentation.py`) now asserts exactly one
`<div class="strip">` per funnel render, on the seed rung, rather than one per stage.

---

## RV20 — provenance retired as a dashboard axis

`provenance` (`s4_takeover._provenance()`) was added 2026-08-18 (commit `971c37a`) as a
secondary item at the end of an unrelated commit, justified by exactly one motivating
name — a Shodan PTR label judged takeoverable since 08-10 whose real MCP service is a
different name, so registering it would intercept no client. It was never exercised on
real data (RV22 measures `SCANNER_PTR_LABEL` at zero occurrences across all five frozen
seeds — the branch it's meant to catch has no reachable input) and it has never appeared
on a frozen snapshot's takeoverable list.

**Measured: it is a lossy function of `sources` and nothing more.** With
`SCANNER_PTR_LABEL` unreachable, `_provenance` is pure precedence over the seed's own
source-family set — `registry` > `censys_web` > everything else:

| `provenance` value | = | source-family combination |
|---|---|---|
| `UNKNOWN` (16,374) | = | `censys` 15,442 + `shodan` 528 + `censys+shodan` 404 |
| `CERT_OR_WEB_PROPERTY` (39,521) | = | `censys_web` 37,846 + `censys+censys_web` 1,048 + `censys+censys_web+shodan` 555 + `censys_web+shodan` 72 |
| `PUBLISHED_LISTING` (9,764) | = | `registry` 9,308 + `censys_web+registry` 420 + five smaller combinations |

On **2,535 rows** the precedence *discards* a source the row actually carries — a name
seen by both a registry and `censys_web` reports `PUBLISHED_LISTING` alone, and the
certificate fact disappears. So `provenance` holds strictly *less* information than the
`sources` column already sitting on the same row, and RV19's per-source-family
breakdown (`derivations.paas_zone_by_source_family`) dominates it outright — same defect
class as the access pane RV04 already retired (a relabeling of a column already present,
presented as an independent axis).

**Retired, not renamed.** `provenance` also names the artefact-checksum table
(`load.py`'s `provenance` table — five per-snapshot checksums plus `code_commit`,
load-bearing for the diff comparability gate, `diff.py`) — an unrelated collision.
Retiring the dashboard *column/filter/axis* ends the ambiguity for free; the checksum
table is untouched, and the pipeline's own `_provenance()` keeps executing and writing
into every new verdict — this story changes no pipeline behaviour, only what this
dashboard renders. Removed: the `/targets` provenance filter/column
(`targets._provenance_label`, `PROVENANCE_COVERAGE_SQL`, the `provenance` axis in
`FILTER_KEYS`/`_TARGET_COLUMNS`/`_FILTER_UNION_SOURCE`), the `/funnel` coverage caveat's
provenance hand-off (`funnel._provenance_handoff_caveat`, deleted), and the watch page's
own `provenance` filter/column (`watch_reader.py`).

**The actionability question the field was standing in for doesn't disappear.** Every
takeoverable/dark row rendered by `watch_reader.render_takeoverable_stage` now carries a
**Sources** column instead — `derivations.source_families_by_host`, RV19's own
per-family split, keyed by host and computed by `funnel.py` (which holds the DB
connection `watch_reader.py` deliberately doesn't) and passed in. A host the watcher
tracks that no loaded snapshot ever seeded renders `unknown — not in this census load`,
never a blank cell or a measured zero. RV22 owns whatever comes next for that question
(distinguishing a scanner-attached name from a published one); this story only removes
the axis that was never able to answer it.

---

## RV22 — a narrow, source-independent signal for the question provenance couldn't answer

RV20 retired `provenance` as a lossy relabeling of `sources`. But the one thing
`provenance` was ever added FOR — telling a scanner-attached name apart from a published
one, so a `takeoverable=true` count isn't overstated — was still open: `_provenance`'s
`SCANNER_PTR_LABEL` branch requires `kind == 'ip'` **and** a non-IP alias on that same
target, and across all five frozen snapshots that combination occurs **zero** times (302
+ 1,608 = 1,910 IP-keyed targets exist; none carries a non-IP alias). The branch is dead
code on every input this census has ever produced, and it fails in the worst direction: a
reviewer filtering for it to find non-actionable names gets an empty result and reads it
as "there are none."

**The motivating example itself doesn't reach the branch.** `coppertruth.net` and
`mcp.bovo.com.tr` are both seeded as `kind='name'` targets (mutual aliases, both carrying
`connect_ips: ["193.38.34.174"]`) — neither is `kind='ip'`, so `_provenance` classifies
**both** `UNKNOWN` today, not one `SCANNER_PTR_LABEL` and one `CERT_OR_WEB_PROPERTY`/
`PUBLISHED_LISTING` as its own docstring implies. Division of labor forbids this story
from editing `s4_takeover.py` to fix the docstring directly (see "Division of labor"
above) — filed upstream instead (see "Upstream dependencies"); this section is the
correction until it lands.

**The candidate signal, found by re-deriving rather than by relabeling `sources`
(`derivations.scanner_ptr_label_candidates`).** One seed record already carries two
independent facts: Shodan's own `_shodan.ptr` flag (`meta.shodan_ptr`) — whether that
record's *entire* `hostnames` list came from a reverse-DNS lookup — and that same
record's own TLS certificate subject CN — what the server operator actually configured it
to answer as. A name is flagged only when **all three** hold on its own record: `ptr` is
true, its authority differs from the cert CN, and an alias on that *same* record equals
the cert CN (the record must supply its own more-credible alternative; a bare mismatch is
not enough — two independently-published names sharing a load balancer's default cert
produce the identical mismatch shape with none of the `ptr` evidence behind it). On
`coppertruth.net`/`mcp.bovo.com.tr` this correctly flags `coppertruth.net` alone.

**Measured on the real census (five frozen snapshots, name-kind targets only):**

| | |
|---|---|
| name-kind targets | 67,488 |
| carry `shodan_ptr = true` | 2,378 |
| …and authority ≠ own cert CN | 808 |
| …and an alias on the same record = own cert CN (**flagged**) | **514** |

**Coverage is narrow by design — 514 of 67,488 (0.76%).** This is deliberate, not a
shortfall: the vast majority of records carry no `ptr` flag at all (censys/registry
sources never set it) or no TLS certificate, and this function is silent about them
rather than guessing `PUBLISHED` for what it cannot see. Absence from the flagged set is
**not** evidence a name was published — only evidence-backed presence is asserted.

**False-positive risk, stated explicitly (the AC3 bar: "would I stake a suppressed
disclosure on this," not "is it usually right").** A self-signed certificate's CN is not
CA-validated — it is server-operator *intent*, not a verified identity, so this signal is
evidence, never proof. The `ptr` + confirming-alias gate exists specifically to keep the
false-positive rate low (it rejects `censys-mismatch.example`-shaped rows — a cert
mismatch with no `ptr` evidence, the shape two real, independently-published names behind
one load balancer produce identically), but it is not a certainty. **Because of this, the
signal is wired in only as an added caveat, never as a filter or a silent exclusion**:
`funnel.py`'s `_takeoverable_stage_html` computes it (`derivations.
scanner_ptr_label_candidates`, scoped to the watcher's own dark-row hosts) and passes it
to `watch_reader.render_takeoverable_stage`, which now states the open risk on **every**
takeoverable finding — not just the ones the signal happens to flag — and additionally
names any flagged host by name. No UI filter or column offers this value for selection;
a reviewer reads the caveat, never a dropdown.

**Outcome recorded where the takeoverable population is consumed on this branch**
(`watch_reader.render_takeoverable_stage` — this repo has no `TAKEOVERABLE.md` generator;
that lives upstream with `watch.py`). The upstream half — removing `_provenance`'s dead
branch and correcting its docstring, and deciding whether to adopt this signal inside
`s4_takeover.py` itself — is filed in "Upstream dependencies" above, per the division of
labor: this branch measures and reports, it does not edit `s4_takeover.py`.

---

## RV11 — the payload contract: numbers AND their prose travel together, server-owned

Filed from the user's dashboard review (dashboard-review.md, 2026-08-24): **JSON API
extraction first, then a frontend-platform spike.** Every module in this package today is
render-and-compute in the same breath — the function that derives a number emits the HTML
sentence that qualifies it, in the same call — so no consumer other than this server's own
HTML renderer can ever exist, and `funnel.py` alone is 1,510 lines of mostly caveat prose.
RV11 establishes the contract RV12/RV13 apply to the rest of the four screens, and RV14
routes it; it does not itself migrate `funnel.py`/`targets.py`/`runs.py` wholesale.

**THE SERVER OWNS THE PROSE, and this is not a hypothetical rule — it already has a real
bug to point at.** `funnel.py`'s in-snapshot RDAP-coverage fallback
(`_fallback_coverage_stage_html`) and `watch_reader.py`'s watcher-present coverage rung
(`render_takeoverable_stage`) each independently built the sentence *"Coverage first: RDAP
has run on N of M names — P%. For Q% of this inventory there is no registration data at
all."* — two authors of one sentence, each computing its own `pct`/`absent_pct` from the
same two numbers. Nothing forced them to agree; they happened to, until the next edit to
either file.

**The contract (`analysis/payload.py`):** a `Figure` namedtuple — `value`, `population`,
`caveat` — where `population` and `caveat` are **plain text, never markup**.
`assert_no_html` walks a whole payload (dict / list / tuple / namedtuple) recursively and
raises `PayloadHtmlLeak` on an HTML tag or entity found in any string, so a caveat
assembled from HTML-flavoured fragments is caught at construction. The renderer is a
CONSUMER: it may add markup (bolding, escaping) but the WORDS come only from the payload —
the escaping decision belongs to whatever renders, never to the payload itself (req 4).

**First conversion, done in this story:** `payload.coverage_figure(checked, total)` /
`payload.render_coverage_caveat_html(figure)` are now the ONE producer and the ONE consumer
of the coverage sentence; both `funnel.py` and `watch_reader.py` call them instead of
building the sentence themselves. `test_payload_contract.py`'s
`test_funnel_and_watch_reader_render_the_identical_coverage_sentence` pins this directly —
loads the real committed fixtures, computes the shared sentence once, and asserts it appears
verbatim in both `funnel.render_body`'s fallback path and `watch_reader.
render_takeoverable_stage`'s watcher-present path. Changing `coverage_figure`'s caveat text
changes both renderers' output with no renderer-side edit (AC3;
`test_changing_the_caveat_text_changes_the_render_with_no_renderer_edit`). The rest of
`funnel.py`/`targets.py`/`runs.py` stays on its existing render-and-compute shape until
RV12/RV13 convert it.

---

## RV14 — read-only JSON routes, contract-tested against the HTML

With RV12/RV13's payloads extracted, each screen's `build_payload` (or `build_runs_payload`/
`build_drilldown_payload`) is a pure function of the DB, taking no connection at render time.
RV14 exposes those same calls as JSON, on the same 127.0.0.1-only process — no new listener,
no new port, no auth: `GET /funnel.json`, `GET /targets.json` (accepts the same query-string
filters as `/targets`), `GET /runs.json`, `GET /drill.json?snapshot=...` (same fallback rule
as `/drill`: an unknown `snapshot` value falls back to the latest loaded run and the payload
carries a `note` saying so, same as the HTML page does — D46, never a silent substitution).
Each JSON route is GET/HEAD only; POST/PUT/DELETE/etc. answer 405 with an `Allow: GET, HEAD`
header, derived from the same route-map mechanism (`server._allowed_methods`) the HTML routes
already use (D110), so a JSON route can never fall out of sync with what it actually serves.

**Why this can't diverge from the HTML by construction.** `server.py`'s JSON handler
(`_build_json_get_response`) calls the exact same `build_payload`/`build_runs_payload`/
`build_drilldown_payload` function the HTML route's `render_body`/`render_runs_body`/
`render_drilldown_body` calls internally — never a second, JSON-specific query. The one new
piece is `payload.to_jsonable` — the same recursive walk `assert_no_html` already does over a
payload tree, turned into a converter: a `Figure` (or any other namedtuple — `derivations.Card`,
`cards.PartitionSpec`) becomes a plain field→value dict, a `set` (hosts, arm names) becomes a
sorted list, a `datetime` anchor becomes its ISO string. `tests/test_analysis_json_routes.py`
is the contract test the story requires: it drives a real running server against the same
committed fixtures `test_payload_contract.py` uses, fetches both `/funnel` and `/funnel.json`
for the identical query, and asserts every named figure's `value` (comma-formatted, matching
`funnel._n`) and `caveat` (plain text) appear in the rendered HTML — so a figure computed only
in `build_payload` and never actually rendered (or vice versa) fails this test, not a future
bug report.

**One deliberate narrowing.** A handful of `cards.render_card` kwargs bags nested inside the
funnel payload (`paas_zone`'s own `pill` dict) carry a Python formatter *function* as a value —
render configuration, not a data fact. `to_jsonable` renders a callable as its own name
(`"<function:_seen_by_pill_variant>"`) rather than crashing `json.dumps` or silently dropping
the key; a JSON consumer has no use for pill styling logic itself, only for the values it
would style, which are already present as plain figures/rows elsewhere in the same payload.

---

## RV18 — frontend platform spike: find-in-page fails completely on Flutter Web/CanvasKit, measured by hand

Gated on RV14 (the JSON API had to exist first, so a candidate client is an additive experiment
against a stable contract, not a migration). The spike built the DRILLDOWN — the screen the
review named as the gate, because it is where long response bodies, SQL text and capture headers
live — against the real `/drill.json` route, for two candidates: a **plain DOM/vanilla-JS client**
(the incumbent, in the comparison rather than assumed away) and a **Flutter Web app** (default
build: `flutter build web` on Flutter 3.44.2 picks **CanvasKit**, confirmed by grepping the
generated `flutter_bootstrap.js` for `"renderer":"canvaskit"` rather than assumed from the
`--wasm-dry-run` warning). Throwaway code lives in `spike/rv18-frontend/` — a Python proxy
(`spike_server.py`) that serves both static clients from one origin and forwards `/api/*` to a
real `python -m analysis serve` process (avoiding a CORS detour that has nothing to do with the
question being measured), a `dom_client/` app, a `flutter_app/` Flutter project, and
`run_spike.py`, a Playwright harness that drives a real Chromium. No dashboard file was touched;
`/drill.json`'s contract is unchanged.

**Method, stated up front because AC3 requires it.** Headless Chrome has no browser chrome at
all — no tabs, no address bar, no find bar — so **no browser-automation tool, in any browser,
can drive the literal Ctrl-F UI**; this is a limit of browser automation itself, not of this
harness. The operative, hands-on substitute: Chrome's find-in-page walks rendered **DOM text
nodes**, so "is the string present in `document.body.innerText`, and does a DOM text locator
resolve it" is the mechanism find-in-page itself relies on — checked directly in a real page via
Playwright, not asserted from Flutter's own docs. Select-and-copy was checked by reading the
**real OS clipboard** after a genuine mouse double-click + `Ctrl+A`/`Ctrl+C`, not
`window.getSelection()` (which Flutter's own reimplemented selection does not populate — checked
and confirmed empty even where the OS clipboard read succeeded). Keyboard navigation was checked
by sending real `Tab` keypresses and reading `document.activeElement` after each.

**Result 1 — find-in-page.** Four independent strings (a marker buried mid-paragraph in a
12,944-byte synthetic capture body, a phrase from the real SQL text `/drill.json` returns, a
synthetic hostname token, a marker inside a synthetic headers block) were each searched for in
`document.body.innerText` after the page settled:

| candidate | marker in body | phrase in SQL | hostname | headers marker |
|---|---|---|---|---|
| DOM/vanilla JS | present | present | present | present |
| Flutter Web/CanvasKit | **absent** | **absent** | **absent** | **absent** |

The Flutter build has **zero DOM elements with an `id` and zero with a `tabindex`** at rest — the
entire rendered surface is a `<canvas>` inside a `flutter-view` custom element, confirmed by
`document.querySelectorAll("*").length` returning single digits beyond the static HTML shell.
Ctrl-F would find nothing, on any of the four strings, every time.

**Result 2 — select-and-copy.** The review's correction stands, sharpened: double-clicking the
canvas + `Ctrl+A`/`Ctrl+C` **does** put real text on the OS clipboard — confirmed by an exact
length match against the source string for both the SQL block (1,745 bytes, byte-identical to
`/drill.json`'s own `card.sql`) and the synthetic long body (12,944 bytes). But `Ctrl+A` is
scoped to **whichever `SelectableText` widget is under the click point**, not the document —
clicking on a bold, non-selectable label a few pixels off the value beside it copies nothing or
copies stale content from wherever focus last was. The DOM candidate's native `Ctrl+A` selects
the whole page regardless of click position, every time — a difference the review's own
"imperfect across a virtualized list" caveat undersells: it is imperfect on a completely static,
one-screen page too, not only under virtualization.

**Result 3 — keyboard navigation.** The DOM candidate's `Tab` order visits six real, distinct
elements (four nav links, the reload button, the headers panel) and wraps cleanly. The Flutter
build's default `Tab` order reaches a hidden `flt-semantics-placeholder` element — Flutter's own
"enable accessibility" affordance — then cycles between the `flutter-view` host and `<body>`,
**never landing on an individual button or link**. Activating the placeholder (`Enter`) did not
change this in the observed session. Keyboard users cannot reach individual controls by `Tab`
under Flutter's default (semantics-disabled) web build.

**Outcome — the finding, not a workaround.** Per requirement 5, this is reported as a finding
rather than designed around: **the drilldown gate fails for Flutter Web/CanvasKit.** Find-in-page
over a long response body — the one thing the DOM gives for free — does not exist on that
candidate under any build configuration this spike exercised. AC4 holds: the HTML renderer is
still the shipping frontend, `/drill.json`'s contract is unchanged, and no pipeline or dashboard
behaviour changed — this story shipped a decision record and throwaway code only.

---

## RV29 — the funnel fits one screen; the how-to-read card is deleted, not moved

Filed from round-2 UX review: the `/funnel` page measured 54,578 bytes / 26 `<p>` / three
headings and needed scrolling to see the takeoverable count. Fixed by deleting RV06's
"how to read this page" preamble card outright and re-homing what it said: the three
methodology captions that still matter (names-vs-IP grain, probe-targets grain, composition-
strip meaning) are shortened and rendered as one `<p>` under the seed rung's own number — the
same shortened text `build_payload` already puts in the JSON `header_figures` caveats (RV12/
RV14), so the JSON↔HTML contract stays exact, just shorter. The rates-not-counts caveat
(D35's per-arm worked example) moved into the MCP-confidence pane it's actually about. The
generic "host rows" caption was deleted with no replacement — `_band_html` already states it,
per band, every render; the how-to-read card's copy was a word-for-word duplicate.

**What made a real difference, found by measuring in a live browser, not by reading the
CSS**: `.bands{display:flex;flex-wrap:wrap}` had no width constraint on `.band`, so each of
the four confidence bands sized itself to its own 150–250-character RV05 tier sentence's
*unwrapped* width — all four claimed the full row and stacked vertically instead of sitting
side by side, over 1,100px combined on a page that measured ~2,300px tall before this story.
Switched to `.bands{display:grid;grid-template-columns:repeat(4,1fr)}`, which forces a column
width and lets the sentence wrap inside it. Two more collapses did the rest: the per-band
`mcp_state` breakdown (already framed as "the drill-down" — DASHBOARD.md, above) and
`watch_reader`'s per-dark-record table now sit behind their own `<details>` instead of always
open — nothing deleted, one click reveals both. "What this census found" (PaaS-zone /
evidence-tier findings — none of the four required questions) now renders inside one closed
`<details class="findings-collapse">` at the same position it always has.

**AC2 ("fits a viewport, asserted mechanically") is checked with a real Chromium
(Playwright)**, not a byte or `<p>`-count proxy — layout facts need a real layout engine.
`tests/test_analysis_funnel.py` boots a real `server.make_server` instance and reads back
`document.documentElement.scrollHeight` vs `clientHeight` at 1366×768 (the single most common
laptop resolution), for both the no-watcher fallback and the watcher-configured takeoverable
branch. Same tool, same non-dependency footprint RV18's spike already established
(`requirements.txt` untouched — only this test imports `playwright`, no shipped code does).

Two texts are pinned verbatim by pre-existing tests and were never shortened: the RV05
per-tier gloss sentences (`test_confidence_pane_carries_one_grounded_sentence_per_tier`) and
the "host grain"/"port grain"/"not a subset"/"any port here" substrings (pinned across three
test files including one over live HTTP). Every reduction here came from shrinking their
surrounding chrome — type size, padding, secondary detail — never their own wording.

---

## Stories

`analysis/` on `main` currently holds only `hosting.py` and `censys_seed.py` —
the two one-shot scripts whose mis-imported domain-takeover zone list caused the
"12 names / 0 open" figure. They are deleted by D01, which also ports the
corrected zone data. The loader, classifier and derivations are ported from
`feat/analysis-dashboard` **in single-DB form**; there is no migration here
because there is nothing on this branch to migrate.

| id | story |
|---|---|
| **D01** | `analysis/` package + single-DB loader — all snapshots into `analysis-db/census.sqlite` with `snapshot`+`arm` columns, WAL, per-snapshot reload by `DELETE`+`INSERT`, `SHA256SUMS` verified, missing-key error / unknown-key note. Deletes `hosting.py` + `censys_seed.py`. `.gitignore` in the same commit |
| **D02** | `classify.py` ported — `domain_class` / `hosting_class` / `paas_zone`, vendored data only, no file read outside this repo |
| **D03** | `inventory` view — dedup by `ROW_NUMBER()`, `sources` unioned, `kind=ip` flagged, both grains available |
| **D04** | Derived columns — `mcp_confidence`, `access`, `last_seen_live`, `last_seen_source` with reason codes; partitions asserted to sum |
| **D05** | `sql.py` — read-only query path via `mode=ro` URI, row cap, table formatter |
| **D06** | Ported derivations as named query functions, with the ~17 value assertions moved onto them directly |
| **D07** | `serve` — stdlib `http.server` on `127.0.0.1`, routing, static assets inline, snapshot-set banner |
| **D08** | Funnel screen — counts only, per-run composition strips, both grains, narrow/wide dark |
| **D09** | Targets table — filters, URL-encoded state, host/port expand |
| **D10** | Card renderer — findings-led headings, hierarchy, partition assertion, SQL in `<details>`, follow-up links |
| **D11** | Runs screen — composition, per-run funnels, no trends |
| **D12** | Comparability-gated diff + the not-comparable bucket with reasons |
| **D13** | Retracted-verdict treatment (`demografix.proxy` case) |
| **D14** | `watch/<date>.json` reader — coverage headline, single takeoverable count, provenance filter, caveat |
| **D15** | Chat — SQL loop, read-only execution, rows shown, defensive output parsing |
| **D16** | Chat filesystem reads — repo-scoped, `.env*` denied, no escaping root, size cap |
| **D17** | Follow-up questions wired to pre-seed the chat |
