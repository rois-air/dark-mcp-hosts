# dashboard review — findings + decisions

Status key: **DECIDED** = ready to file as PRD stories. **OPEN** = still under discussion.

# general
- very slow. for example targets table expanding a row doesnt work or work with big latency.
  - **MEASURED:** `/targets` 2 ms, `/funnel` 2 ms, first expand of a host **2.0–2.6 s**,
    repeat expand of the same host 2 ms. Root cause: `port_rows` runs
    `SELECT … FROM inventory_derived WHERE host = ?` and the query plan is
    `SCAN inventory_derived` — no index on `host` — over a 1.3 GB table, plus one
    `captures` lookup per port (`targets.py:435-452`).
  - **DECIDED:** add the `inventory_derived(host)` index at load time. Defect fix, own story.
  - **DECIDED:** the full-page reload per expand (expand is a plain link, `targets.py:7`)
    goes away with the Flutter/JS frontend — it will still feel wrong at 20 ms. Folded
    into the frontend decision, not fixed separately in the server-rendered page.
- links show as blue color that doesnt contrast well in the background
  - **DECIDED:** those are un-classed `<a>` falling back to the browser default. Global
    `a{color:var(--accent)}`, contrast checked ≥4.5:1 on both themes.
- when actions takes time there is now progress indicator (for example in the chat)
  - **DECIDED:** delivered by the streaming chat transport (see *chat* below) — a chat turn
    is up to 2×60 s of `claude` subprocess time behind one synchronous POST today, so there
    is nothing to show progress with until that transport changes.
- increase font size
  - **DECIDED:** yes. Base 15px → 16px, with the type scale moved up with it.
- use more of the screen width
  - **DECIDED:** yes. `.wrap{max-width:1120px}` widens; running prose keeps its own
    ~74ch measure so the caveat text stays readable at full width.
- what technological stack is currently used? consider migrating to flutter
  - **CURRENT:** stdlib `http.server` + `sqlite3`, server-rendered HTML with an inline
    stylesheet, zero JS, zero dashboard dependencies (`requirements.txt` is httpx +
    dnspython, neither used by this layer), bound to 127.0.0.1 only.
  - **DECIDED:** *JSON API extraction first, then a frontend-platform spike.* The API
    layer is a prerequisite either way (the streaming chat needs it, and the 439
    markup-asserting tests across 10 files move to payload assertions once instead of
    twice), and it makes the frontend choice reversible: a Flutter client becomes an
    additive experiment against a stable API rather than a migration.
    **Server owns the prose.** Every caveat sentence travels in the payload beside the
    number it qualifies, never duplicated in the client - otherwise a number and its
    caveat drift apart, which is the single most likely way this port rots.
  - **MEASURED (correcting the record on Flutter Web text):** select-and-copy DOES work -
    via `SelectionArea`/`SelectableText`, i.e. Flutter reimplementing it, not free by
    default, and imperfect across a virtualized list (only built rows are selectable).
    The objection that stands is **browser find-in-page**: CanvasKit and the WASM renderer
    paint text to a canvas, there is no DOM text for Ctrl-F, and the HTML renderer that
    used to avoid this was removed in recent Flutter. This matters little for the
    65,659-row table (virtualized in any framework, so Ctrl-F never sees the whole set and
    the real answer is server-side search) and a lot for the drilldown - long response
    bodies, SQL text, capture headers - where the DOM gives find-in-page for free.
    **That drilldown check is the spike's gate, not text selection.**

# targets table
- show as columns - seed, probe result, mcp verdict (OPEN/AUTH/...), takeover verdict
  - **DECIDED:** three of the four already exist under other names (Source = seed,
    Access = OPEN/AUTH, Takeover = takeover verdict). The missing one is **probe result**
    = `resolution_status` (ALIVE_NOT_MCP 37,481 · ALIVE_MCP 25,117 · DEAD_A_RECORD 1,912 ·
    NO_DNS 780 · INCONCLUSIVE 352 · DANGLING_CNAME 17). Add it as a column.
  - **DECIDED (rollup):** the host-grain row shows the **highest mcp_confidence** port and
    the **highest takeover confidence** verdict. Expanding the row shows the sub-targets.
    No "±n ports differ" marker — the expansion is the disclosure.
- dropdowns - enable multi select
  - **DECIDED:** multi-select on `mcp_state`, `takeover`, `arm` only; every other axis
    stays single-select. Every "unrecognised value → dropped, and why" note and every
    caveat that names one value per axis becomes plural.
  - **DECIDED:** `access` is REPLACED by `mcp_state` on the targets table too - column and
    filter both. Same reason the funnel pane goes (below): access is a pure function of
    `mcp_state`, so filtering by confidence AND access filters one column twice, and
    `mcp_state` is strictly more expressive than the two axes it replaces.
- provenance - doesn't exist - remove or implement
  - **MEASURED:** the column and the filter are real (`targets.py:186,282-288`) but
    `provenance` is **NULL on all 65,659 rows** — it is only ever populated in the
    watch/dark-reach data, never in inventory.
  - **DECIDED:** remove it from the targets filter axes; keep it where it has values.
    General rule to implement with it: auto-hide any filter axis with fewer than 2
    distinct values, which kills this whole class of dead dropdown.
  - **MEASURED (what the word even means - it means TWO unrelated things):**
    (1) the `provenance` **table** holds five per-snapshot artefact checksums -
    MANIFEST.json, 01_seed.json, 02_captures.jsonl, 03_state.json, 04_verdicts.json -
    plus a `code_commit` per snapshot. Real, populated, load-bearing for the diff
    comparability gate (`diff.py:6-14`).
    (2) the `provenance` **column** is an upstream stage-4 verdict field separating
    **published names from scanner artefacts**. `watch_reader.py:120-125` uses it for
    exactly one purpose: stopping a reader treating a scanner artefact as actionable,
    since registering one would intercept no client. It is an OPTIONAL verdict key
    (`load.py:57`), absent from every loaded snapshot, hence NULL on all 65,659 rows.
    One word for pipeline-artefact checksums and for name-origin classification - and the
    meaning the targets table exposed is the one with no data behind it.
  - **DECIDED:** rename the artefact-checksum table (internal, one consumer) so the word
    names one concept. The verdict field's name is upstream-owned and stays; wherever it is
    surfaced it gets labelled by what it distinguishes, not by the bare word.
  - **MEASURED (what the column actually is):** `s4_takeover._provenance()`
    (`s4_takeover.py:764`) - **how we came to know the name**, from the seed file alone:
    `PUBLISHED_LISTING` (a source starting `registry:` - someone published it in an MCP
    registry) - `CERT_OR_WEB_PROPERTY` (a `censys_web` source - certificate or web-property
    match) - `SCANNER_PTR_LABEL` (the PTR label of an IP-keyed target, or an alias attached
    to one - nobody published it) - `UNKNOWN` (a host-arm name that is neither, and
    deliberately a real answer: guessing "would put a confident label on the thing this
    field exists to expose"). Its purpose, per its own docstring: **a `takeoverable=true`
    count is not a count of anything actionable without it.**
  - **MEASURED (why it is empty - not a defect):** `_provenance` was added on **2026-08-18**
    (commit `971c37a`); the newest frozen snapshot is **2026-08-17**. Every snapshot the
    census loads predates the field - **0 of 3,298** verdict records across all five
    `04_verdicts.json` carry the key, so the loader can only read NULL. The other path that
    populates it (`watch.py:248-250`, computed live from the seed at watch time) yields
    nothing either, because `watch/` is empty - no dated file has ever been produced.
  - **MEASURED (running the real function over the frozen seeds):**
    `2026-08-10-shodan-only-1581` UNKNOWN 1,279 - `2026-08-13-shodan-censys-18085` UNKNOWN
    12,732 - `2026-08-16-censys-web-27228` CERT_OR_WEB_PROPERTY 13,614 -
    `2026-08-17-censys-web-delta-12740` CERT_OR_WEB_PROPERTY 6,370 -
    `2026-08-17-registry-scrape-9764` PUBLISHED_LISTING 9,762. **`SCANNER_PTR_LABEL`: 0, in
    every snapshot.**
  - **MEASURED (what is in UNKNOWN - 14,011 names):** every name whose only seed evidence is
    a Shodan or Censys **host-scan** record - seen on a certificate or banner, with nothing
    saying whether anyone publishes it. Not a failure bucket; it is the arm this project
    started from, and it is the bucket a reviewer has to look at rather than skip.
  - **MEASURED (SCANNER_PTR_LABEL is unreachable, and it is the branch that mattered):** the
    branch needs `kind == 'ip'`, and IP-keyed targets exist (302 + 1,608) - but across all
    five snapshots, IP-keyed targets with a non-IP-literal authority: **0**, and with a
    non-IP-literal alias: **0**. The reverse-DNS labels are not recorded on those targets;
    aliases are populated (15,197 in the 08-13 snapshot) but only on `kind='name'` targets.
    So the docstring's own worked example - a takeoverable name that entered as a scanner
    PTR label on an IP whose real MCP service is a different name - classifies as
    **UNKNOWN**, not SCANNER_PTR_LABEL. The guard does not catch the case it was written
    for, and it fails silently in the worst direction: filtering for SCANNER_PTR_LABEL to
    find non-actionable names returns nothing and reads as "there are none".
  - **MEASURED (it is a lossy relabeling of `sources`, nothing more):** with
    SCANNER_PTR_LABEL unreachable, the remaining logic is pure precedence over the
    source-family set - registry > censys_web > everything else. UNKNOWN 16,374 = censys
    15,442 + shodan 528 + censys+shodan 404. CERT_OR_WEB_PROPERTY 39,521 = censys_web
    37,846 + censys+censys_web 1,048 + censys+censys_web+shodan 555 + censys_web+shodan 72.
    PUBLISHED_LISTING 9,764 = registry 9,308 + censys_web+registry 420 + five smaller
    combinations. On **2,535 rows the precedence discards a source the row carries** - a
    name in both a registry and censys_web reports PUBLISHED_LISTING and the certificate
    fact vanishes. So it holds strictly LESS information than the source set already in the
    row, and RV19's per-source breakdown dominates it. Same defect shape as the access pane.
  - **MEASURED (when and why it was added):** 2026-08-18 10:50, commit `971c37a` - and not
    as its own work. A secondary item at the end of a large commit about de-gating the
    platform lane, justified in one sentence: "a provenance field, because a takeoverable
    count is not a count of anything actionable - [a name] has been high-confidence
    takeoverable since 08-10 and registering it would intercept no client, being a Shodan
    PTR label on an IP whose real MCP service is a different name. UNKNOWN is a real value,
    not a fallback to guess around." One motivating case, six days old, and the branch for
    that case is the unreachable one. Never in a frozen snapshot, never exercised on data.
  - **DECIDED:** retire it from the dashboard rather than rename anything - deleting the
    column ends the table/column name collision for free and removes code instead of adding
    it. The backfill story is CANCELLED (work for nothing). The pipeline field stays; only
    the dashboard axis goes. The QUESTION it was asked - is this takeoverable name
    actionable - stays open and is owned by RV22.
  - **DEFERRED by the user (2026-08-24):** "for now ignore the provenance". RV20 and RV22
    are parked out of the current loop run (`PARK="RV20 RV22 RV11"`), not dropped.
  - **SUPERSEDED:** settle the unreachable branch first (either make it derivable from the
    seed with its false-positive risk stated, or remove it and record that the worked
    example lands in UNKNOWN), then backfill provenance onto the five frozen snapshots -
    it is a pure function of `01_seed.json`, so zero network, no re-probe, no stage-4 re-run.
    Never mutate a frozen snapshot: write an overlay artefact and leave the checksums
    byte-identical. Mark backfilled values as backfilled, with the code version.

# funnel
- loads of text, make the page more self explanatory and clear.
  - **DECIDED:** a caveat that exists because *a number is misleading* stays but collapses
    into a `<details>` next to the number it qualifies; a caveat that is *methodology*
    moves into one "How to read this page" block at the top. Per-caveat classification
    pass over `funnel.py` (1,510 lines, mostly caveat prose).
- PaaS breakdown panel - PROBED means appeared in the seed or that the probed succeeded (wasn't dark)
  - **MEASURED (round 1):** neither, as labelled. It is `count(DISTINCT host)` over
    `inventory_derived` for the zone (`derivations.py:382-388`).
  - **MEASURED (round 2 - the real answer):** the two populations are IDENTICAL in this
    census, which is exactly why the label reads ambiguously - it is simultaneously both.
    Seed table: 67,817 (target_id, snapshot) rows but only **65,659 distinct target_ids**,
    which is exactly the inventory row count. Seed rows with no captures: **0**. Seed rows
    with no state row: **0**. So nothing was seeded and skipped. The 2,158 difference is
    the same targets appearing again in a LATER snapshot - all 2,158 target_ids are in
    inventory under another snapshot, none is missing - and inventory keeps one row per
    target with `snapshots_seen` listing every run it appeared in (2,131 rows list more
    than one). The only genuine exclusions: one malformed capture line (`load_exclusions`,
    a shodan-only snapshot) and 1,608 IP-literal targets held out of the name views,
    none of which are in the 2,158.
  - **DECIDED:** do NOT rename the column to one of the two readings. Label it as both,
    and put the queried "seeded targets with no probe = 0" figure beside it, so the
    equality is checkable rather than asserted. Explain the 67,817-rows / 65,659-targets
    difference where a reader comparing the seed file's line count can see it. Rewrite the
    caveat block at `funnel.py:1103-1119` that reasons from the old label; the "a zero here
    means we never looked" distinction must survive intact.
- PaaS per source (censys / registries / shodan) - does anything like this exist?
  - **MEASURED:** no. What exists is per-**arm** (`paas_zone_watchlist_by_arm` + the
    panel's "Seen by" column, over `censys+shodan` / `censys_web` / `registry`). An arm is
    a **run**, not a source, and here the difference is material. From the per-row `sources`
    JSON: censys_web 39,968 rows - censys 17,478 - registry 9,764 - **shodan 1,581**. The
    arm labelled `censys+shodan` is 15,442 censys-only against **528** shodan-only, and
    shodan-sourced targets also sit inside the censys_web arm (627) and the registry arm.
    **Shodan is 2.4% of the census** despite being the seed this project is named after;
    the arm label materially overstates it.
  - **MEASURED (worth building - the split is nowhere near uniform):** registry-published
    servers cluster on `workers.dev` (344, all registry), `vercel.app` (235, 229 registry),
    `onrender.com` (154, all registry), `run.app` (51, all registry); censys_web finds the
    Azure estate (`azurecontainerapps.io` 264 / 250 censys_web, `azurewebsites.net` 218 /
    210); censys owns `icontainer.run` (39 / 35 censys); shodan appears in 2 of 25 zones.
  - **DECIDED:** build it, from the `sources` JSON's source family - and present it as
    **overlapping sets, never a partition** (1,048 rows are censys+censys_web, 555 are
    three-way), so no percentage sums to 100 and no total is implied to be the sum of the
    source columns. Keep the per-arm view too, distinctly labelled: arm answers "which run
    saw it", source answers "which source vouched for it".
- access pane doesn't sum to the probed targets/hosts
  - **MEASURED:** it sums exactly, to a different population. AUTH_GATED 19,046 + OPEN
    14,274 + UNREACHED 12,605 + DISABLED 133 = 46,058 = the MCP-positive targets.
    65,659 - 46,058 = 19,601 = the `mcp_confidence=NONE` band, where `access` is NULL by
    construction. Rows with `access` NULL and confidence != NONE: 0.
    `funnel.py:326-340` asserts this partition and raises if it ever breaks.
  - **MEASURED (the axis carries no information):** `derive.mcp_confidence(mcp_state)` and
    `derive.access(mcp_state)` are two pure functions of the SAME single column
    (`derive.py:91-108`). The crosstab is 1:1 with no exceptions - each of the 6
    MCP-positive states maps to exactly one (confidence, access) pair and no pair holds
    two states:
    `MCP_AUTH_PROTECTED CONFIRMED/AUTH_GATED 19,046` - `MCP_OPEN CONFIRMED/OPEN 13,804` -
    `MCP_PRESENT_UNREACHED INDICATED/UNREACHED 9,427` -
    `MCP_ENDPOINT_PROBE_FAILED PROBABLE/UNREACHED 3,178` -
    `MCP_OPEN_UNCONFIRMED PROBABLE/OPEN 470` - `MCP_PRESENT_DISABLED CONFIRMED/DISABLED 133`.
    Both panes together hold precisely the information of that one 6-row table.
  - **MEASURED (UNREACHED conflates two provenances):** the band merges
    `MCP_PRESENT_UNREACHED` (9,427 - seed evidence only, our probe never reached the
    endpoint) with `MCP_ENDPOINT_PROBE_FAILED` (3,178 - we DID probe, MCP proof tokens
    were present, the endpoint probe failed). One band for "we never looked" and "we
    looked and it broke".
  - **MEASURED (DISABLED is not seed-derived and is not dark):** `MCP_PRESENT_DISABLED`,
    CONFIRMED tier. It fires when the response body says so - `s3_classify.py:85` matches
    `mcp server is not enabled|ai features are not enabled|mcp (is )?disabled`. A live
    host, answering us, reporting the MCP feature switched off. Dark is a different axis
    entirely ("once served MCP, now doesn't" - resolution/DNS).
  - **DECIDED:** drop the Access pane. Make the 6-state `mcp_state` breakdown the
    expansion inside the MCP confidence pane instead - strictly more information than both
    panes hold today, in less space, and the UNREACHED conflation dissolves for free (the
    two states sit apart in their own confidence tiers).

# funnel — the four questions the page must answer
**DECIDED:** the page exists to answer exactly these four, in this order, and a rung that
serves none of them does not belong on it:
1. How many targets/hosts did we probe. (Already good.)
2. How many of them are MCP - the mcp_confidence pane, expandable to the 6 `mcp_state`
   values. Replace the prose with one sentence per tier (below).
3. How many are dark vs live.
4. How many are takeoverable.

**DECIDED — the four confidence sentences** (grounded in `s3_classify.py`, not restated
from the enum names; the grey-area tiers get the most words because that is where a
reader is most likely to over-read the number):
- **Confirmed - 32,983.** We spoke MCP to it. A completed handshake or `server/discover`,
  or a 401/403 carrying an MCP-specific auth challenge, or a body saying MCP is switched off.
- **Probable - 3,648.** MCP-specific evidence in a response we actually got, but never a
  completed handshake: a 2xx carrying an `mcp-session-id` header and nothing further (470),
  or MCP proof tokens present while the endpoint probe itself failed (3,178).
- **Indicated - 9,427.** We never obtained MCP evidence ourselves. The seed said MCP - a
  leaked `mcp-session-id` in a TLS banner, or a registry listing - and our probe never
  reached the endpoint. Weakest tier, and a fifth of the MCP-positive population.
- **None - 19,601.** Probed, no MCP evidence. Includes 3,061 unreachable and 629
  indeterminate (TLS/WAF/redirect), where the honest reading is "we couldn't tell", not
  "it isn't MCP".

# chat
- queries and prints a long list of results. prefer the llm to narrate what's the query
  reveled and show the raw data optionally on click. natural conversaion like in a claude
  code session (is it possible to integrate claude's own harness to the site without
  reinventing?)
  - **DECIDED (ordering):** narration first, raw data on click. Rows and the SQL that
    produced them render in a collapsed `<details>` ("42 rows · show") attached to the
    narration. Every sentence stays pinned to evidence the reader can open, copy and
    re-run — but the evidence is no longer the first thing on screen.
    This **amends `DASHBOARD.md` rule 4** ("the rows are shown to the user, then the model
    narrates") and the `chat.py` module docstring, which currently mandate the inverse
    ordering explicitly. Amend both in the same story; do not leave them contradicting
    the code.
  - **DECIDED (SQL is optional):** not every question needs a query — many are answered
    from the repo's code and docs. The system prompt currently pushes the model to emit
    SQL as the primary move and treats "no query named" as a `not_checked` failure
    (`_NOT_CHECKED_NO_QUERY`). Rewrite it: querying and reading files are peer tools, the
    model picks per question, and "answered from `s3_classify.py`" is a first-class,
    fully-checked outcome — not a caveat.
  - **DECIDED (agentic, no template):** behave like a Claude Code session — loop tools as
    needed, no fixed two-call shape, no `describe_cohort` template. A question like
    "what identifies the MCP_ENDPOINT_PROBE_FAILED targets, what do they share, what flow
    labeled them" is answered by however many queries and file reads it takes.
  - **DECIDED (harness):** integrate Claude's own harness rather than reinventing the loop.
    `claude -p --output-format stream-json` with the census exposed as a read-only MCP
    server carrying exactly two tools — `run_sql` on the existing `mode=ro` connection,
    and `read_repo_file` on the existing `fs_read` boundary (repo-scoped, `.env*` denied,
    size-capped, `snapshots/` still out of scope per D28). Claude runs its own tool loop;
    this layer keeps owning what the tools will actually do.
    Consequences to carry in the stories: an SSE/streaming endpoint replaces the
    synchronous POST form (and gives the progress indicator above); the model chooses its
    own query count, so cost per turn is no longer bounded at 2 calls × ~$0.08 — the turn
    needs a visible call/cost counter and a hard ceiling.
  - **UNCHANGED — do not weaken:** the LLM stays a narrator. It may not issue a verdict on
    dark-state, resolution, RDAP or takeover; those stay deterministic and auditable.
    Read-only DB connection, repo-scoped file reads, no shell, 127.0.0.1 only.

# sequencing — console branch vs the API extraction
- **MEASURED (the rebase surface is one file):** `review-console` is a descendant of
  `feat/census-dashboard` and adds, in `analysis/`: `decisions.py` (+281), `pipeline_reader.py`
  (+187), `recheck.py` (+104), `review.py` (+1,291) — all NEW files — plus `server.py` (+284)
  and `__main__.py` (+13). It never touches `funnel.py`, `targets.py`, `runs.py`, `cards.py`
  or `chat.py`, which are exactly the modules RV11–RV13 split. The whole overlap is
  `server.py`'s route map, where the API routes are additive. 6 R stories remain
  (R23, R25–R29).
- **DECIDED:** do NOT stop the console. Reorder instead:
  1. RV tiers 1–3 run NOW on census (RV01–03, RV04–07, RV19, RV08–10) — zero file overlap
     with the console, so zero rebase cost.
  2. Console finishes its remaining stories and is **REBASED onto census** (the user's
     decision, 2026-08-24: "I want the console to be rebased onto the census" - not merged,
     so console's history lands linearly on top of census's).
  3. THEN the API tier (RV11+) runs on a tree that already contains `review.py`, so the
     split happens once and there is no rebase at all.
  Reason beyond the file counts: the review console is the most interaction-heavy screen in
  the project, so it should INFORM the RV11 payload contract and the RV18 frontend spike
  rather than be retrofitted to them. RV11 is parked until the merge for exactly that reason.

# rebasing the console onto census — the mechanics, decided in advance
- **MEASURED:** the branches diverged at `6f00a23` (2026-08-23, "verify D112"): **17 commits
  census-side, 60 console-side**. (An earlier note in this file claimed console was a
  descendant of census; that was a misread `&&` short-circuit and is corrected here.)
- **Code conflicts are small and two-sided:** `server.py` (census +47 / console +284) and
  `__main__.py` (+12 / +13). `funnel.py`, `runs.py`, `derivations.py` are census-only;
  `review.py`, `decisions.py`, `pipeline_reader.py`, `recheck.py` are console-only.
- **The real cost is `prd.json`, not the code.** Every console story is an
  implement+verify pair and both halves touch `prd.json`, so a plain 60-commit replay
  conflicts on that one file dozens of times.
- **DECIDED resolution rule, applied mechanically rather than by eye:** a console commit
  may only (a) flip one of its OWN R stories to `passes: true`, or (b) edit that story's own
  text. It must never alter a census story or an RV story. So at each conflict the
  resolution is: take census's story list as the base, apply the incoming commit's R-story
  delta, keep everything else from census. Script it and drive the rebase with it - do not
  hand-resolve 60 times, and do not let `git add -A` from either loop pick a side.
- **Preconditions before starting the rebase:** write `STOP_RELAUNCH` in the console
  worktree and let the current iteration finish (a rebase mid-loop would fight the loop's
  own commits), confirm no `ralph.lock` in either worktree, and have a green `pytest` on
  both branches first so a post-rebase failure is unambiguously from the rebase.
- **After the rebase:** run the full suite on the rebased branch before anything merges
  onward. The union of two independently-green suites is not itself known to be green -
  console's tests were written against a `server.py` route map census has since changed.
