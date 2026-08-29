# acquire.py — defensive holds

Design agreed 2026-08-24. Implemented; `approvals.py` produces its input.

Names in this document are `.example` placeholders on purpose: real
third-party hostnames do not travel with the code (see `.gitignore`).

## What it is

A root-level tool, sibling to `watch.py` and `freeze.py`, that occupies names
the watcher found takeoverable so nobody else can. Two lanes:

- **Domains** — buy the registrable name, point it at the sinkhole IP.
- **Tenant slots** — claim the platform app name (Vercel, Railway), deploy a
  proxy to the sinkhole.

**Defensive hold only** — names are held, not operated, and the holding is meant
to end (see Renewal).

It is deliberately **outside** the `darkhosts/` package.

## The boundary change

`CLAUDE.md` hard rule #1 currently reads "Detection only. NEVER register,
claim, purchase, or provision any domain..." — a claim about the whole repo.
It narrows to a claim about the pipeline:

> **The pipeline never acquires.** No module under `darkhosts/` registers,
> claims, purchases or provisions anything; `tests/test_detection_only.py`
> proves it by scanning that package. Acquisition lives in `acquire.py`, is
> driven only by an approvals file, and is the only place in the tree that can
> spend money — enforced by the same test.

`README.md`'s boundary section gets the same split. This is a conscious
replacement of the invariant, not a loophole: the guard test already scans
`darkhosts/**` only, and that scoping becomes intentional rather than
incidental.

## Inputs

**Approvals file** (JSON, produced by `approvals.py`). Each row carries the
**resolved acquisition target** — `domain` for the registrar lane, `platform` +
`slot` for the platform lane — never a bare host. `acquire.py` does not derive
it and has no fallback if it is missing.

Nobody types a domain. `approvals.py` derives it from the pinned run: the
registrable name via `s4_takeover._registrable_domain`, which is a
last-two-labels heuristic with an eight-entry SLD list and *not* a
public-suffix lookup. It stays that way on purpose — it must return the same
name stage 4 handed to RDAP, or we would buy something whose availability was
never checked. The guard behind it is on this side: `_is_bare_public_suffix`
refuses a target that reduces to a public suffix (`github.io`, `ne.jp`), so a
wrong boundary becomes a refused row rather than a wrong purchase.

A slot is read off the platform's own `cname_patterns` suffix from
`platforms.json`, taken from the host or from its CNAME chain in the run's
`02_captures.jsonl` when the host is a custom domain pointed at the platform.
A remainder that still contains a dot is refused, not approximated.

**Config** (`config.py` or acquire-local constants; secrets from env, never the
tree — `test_no_real_contact_address_anywhere_in_the_tree` enforces that):

| Setting | Purpose |
|---|---|
| `ACQUIRE_MAX_PRICE_PER_DOMAIN` | hard per-domain ceiling |
| `ACQUIRE_MAX_SPEND_PER_RUN` | hard per-run ceiling |
| `ACQUIRE_SINKHOLE_IP` | A-record target for acquired domains |
| `ACQUIRE_SINKHOLE_URL` | proxy destination for held tenant slots (needs TLS) |
| `VERCEL_TOKEN` | Vercel auth |
| `RAILWAY_TOKEN` / `RAILWAY_PROJECT_ID` / `RAILWAY_ENVIRONMENT_ID` | Railway auth; a service lives inside a project and environment |
| Namecheap `API_USER` / `API_KEY` / `USERNAME` / `CLIENT_IP` | registrar auth |
| Registrant contact fields | ICANN-required; env only |

`preflight()` checks these once, before any client is built, and raises
`ConfigError` naming every missing setting at once. Only what the batch
actually uses is checked: a Railway-only file is never asked for registrar
credentials, a dry run is never asked for a platform token (no platform client
is built in one), and the registrant contact is asked for only by a live run,
since `domains.create` is its only caller. A caller that passes its own client
has solved auth its own way and that lane is skipped.

The one asymmetry worth knowing: the `getList` reconcile runs in BOTH modes, so
a domain row needs Namecheap credentials even for a dry run.

## Registrar

Namecheap (`namecheap.domains.create`) — widest TLD coverage among registrars
with a real creation API, and it supports the extended attributes that ccTLDs
such as `co.za` require. WHOIS privacy **on**. Auto-renew **off**.

A TLD Namecheap cannot sell is a `TLD_UNSUPPORTED` row, i.e. a manual work
item. **Never a silent skip.**

## Run

0. Preflight the credentials this batch needs. Nothing is called or written if
   any are missing.
1. Load approvals.
2. Reconcile against `namecheap.domains.getList` — the registrar is source of
   truth. This closes the charged-but-not-logged crash window for one API call.
   Already-held rows log `ALREADY_HELD` and are skipped.
3. Order deterministically by domain. `ponytail:` arbitrary order — impact
   ordering (strongest observed `mcp_state`, or a human rank) deferred.
4. Per row: TLD supported → availability + price → caps → buy.
5. `--dry-run` performs every step including the real price quote and cap
   arithmetic, and never calls `create`. Rows log `DRY_RUN`. This mirrors the
   pipeline's existing `--dry-run` convention and is the pre-flight for every
   real pass.
6. On purchase, write DNS: an A record for the apex **and one per observed name
   under it**, all pointing at `ACQUIRE_SINKHOLE_IP`. With no sinkhole IP set
   the purchase still happens — registration IS the hold — and the row records
   `dns_records_pending`. Note that NOT writing records is not neutral:
   `create` sends no `Nameservers`, so a fresh domain sits on the registrar's
   default DNS and its **parking page** answers — ads, served to stale MCP
   clients calling a name we hold defensively. So the zone is explicitly
   cleared (`setHosts` with zero records) rather than left alone; the name then
   resolves to nothing and clients fail closed. Observed names come from
   `watch.watched_names()` filtered by suffix — every MCP-suspect name the
   census ever saw under that apex, not just the latest run's. Owning the apex
   already denies an attacker every other name, so the record set only decides
   what the sinkhole receives.
   *Gotcha:* `domains.dns.setHosts` **replaces** the whole record set — send
   every record in one call.
7. Write `acquire/<date>.json`, `T<HHMMSS>`-suffixed if one exists, exactly as
   `watch.py` does.

## Statuses

Every row gets one, with its quoted price:

`PURCHASED` · `DRY_RUN` · `ALREADY_HELD` · `UNAVAILABLE` ·
`EXCEEDED_DOMAIN_CAP` · `EXCEEDED_RUN_CAP` · `TLD_UNSUPPORTED` ·
`REGISTRAR_ERROR`

A row that does not fit the remaining run budget is `EXCEEDED_RUN_CAP` and the
run continues evaluating the rest — a cap is a filter, not a stop.

Each `PURCHASED` row records `expires_at`. No alerting is built; the date has to
be in the data so a future branch can use it.

## Tenant slots — Vercel and Railway

Same tool, same approvals gate, same per-run log. Different acquisition verb:
no money changes hands, so the spend caps do not apply and a **per-platform
`TokenBucket`** paces creation instead (same primitive stage 4 uses to pace RDAP
per registry). Volume is unbounded; rate is not.

### What the data says about targetability

Measured across `snapshots/*/01_seed.json` — 232 unique `*.vercel.app`, 255
unique `*.up.railway.app`:

| shape | Vercel | Railway |
|---|---|---|
| bare `<name>.<suffix>` | 33 | 3 |
| hyphenated | 185 | 251 |
| unreproducible (commit hash / opaque code) | 14 | 1 |

Railway's `platforms.json` caveat warns that generated domains carry an opaque
code (`g05ns7.up.railway.app`). **The captures contradict it**: exactly one
observed name has that shape. The caveat was written from docs; this is
measured, and it is why the lane is worth building.

Vercel's URL grammar embeds `<scope-slug>`, so `foo-bar.vercel.app` is either
project `foo-bar` unscoped or project `foo` in team `bar`, and nothing in the
hostname distinguishes them. Acquire does not try to: it attempts the **whole
label as a project name** and lets the platform decide.

### Claim procedure

1. Create the project/service named for the target label.
2. Read back its domains; require an **exact match** on the target hostname.
   Vercel will happily hand you `<label>-<yourteam>.vercel.app` instead — a
   success response that captured nothing.
3. Deploy the placeholder.
4. GET the target hostname and confirm **our own placeholder** answers it,
   checked on an `x-darkhosts-hold` header rather than a status code — the
   no-sinkhole placeholder returns 404 on purpose, and so does an unclaimed
   slot, so status alone cannot tell the two apart.

**Nothing is ever deleted.** Once step 2 passes the slot is ours, and no later
failure releases it: a failed deploy or an unconfirmed live check reports
`CLAIMED_UNVERIFIED` and the hold stands. Deleting there would hand the slot
straight back to whoever was going to take it — the asymmetry decides it, since
a junk project is clutter and a released hold is a re-opened vulnerability.
There is deliberately no delete/destroy call anywhere in the module, and a test
asserts the clients have no such capability.

`CLAIM_FAILED` means one thing only: we did not capture the target hostname.
Anything created along the way is retained and surfaced by id
(`orphan_needs_manual_cleanup`) for a human to remove deliberately.

### Placeholder

Two modes, switched by whether `ACQUIRE_SINKHOLE_URL` is set. Flipping between
them is config plus a redeploy, never a code change.

**No sinkhole yet (current state)** — serve a plain **404 for every path**. The
slot is occupied, which is the whole defensive point, and stale MCP clients fail
closed. Both placeholders still set `x-darkhosts-hold: <slot>` so the live check
can recognise our own deploy.

**Once the sinkhole is deployed** — server-side proxy, so requests arrive intact
rather than as a redirect an MCP `POST` would drop. Two declarative artifacts, no
application code:

- **Vercel** — `vercel.json` rewrite:
  `{"source": "/(.*)", "destination": "https://<sinkhole>/vercel/<slot>/$1"}`
- **Railway** — `nginx` image, `proxy_pass` to the sinkhole with
  `X-Original-Host`.

The slot travels in the destination path, so the sinkhole identifies the source
without trusting forwarded headers.

*Consequence:* a proxy makes held slots consume **your** metered platform usage
— stale MCP clients retry on a loop, and that counts against Vercel's included
transfer and edge requests. The domains lane has no equivalent cost.

### Statuses

`CLAIMED` · `CLAIMED_UNVERIFIED` (held, placeholder unconfirmed — the expected
state until the sinkhole exists) · `CLAIM_FAILED` (did not capture the target) ·
`ALREADY_HELD` · `PLATFORM_ERROR` · `MECHANISM_UNSUPPORTED` (e.g. a Railway
custom-domain row)

### Evidence feedback

A claim attempt is a measurement. `claim_tenant_slot` is `null` for Railway and
`true`-at-medium-confidence for Vercel — set from a staff forum post, not docs.
Outcomes update `platforms.json` with dated, first-hand evidence, in the same
style as the existing Heroku and Vercel research entries. A successful claim
settles the mechanism; a failure narrows it.

### Vercel custom domains

Also built, and it is Vercel's **best-evidenced** mechanism
(`claim_custom_domain: true`, from docs: TXT verification is demanded only "if
the domain is in use by another Vercel account"). Same code path — create a
project, attach the dangling custom domain, deploy the placeholder — against a
different candidate set: dark names CNAME'd to `*.vercel-dns.com`.

## Watcher change: HELD

Once a held name points at the sinkhole it resolves, so the next watcher run
would judge it not-dark, drop it from `takeoverable`, and print it as
`RESOLVED` — indistinguishable from the real owner having fixed it. Wrong on
both counts: we neutralised it, and our renewal clock is running.

The watcher reads the acquire logs and reports such a name as **`HELD`**, in
its own bucket in the run JSON and its own line in `_report`. Held tenant slots
count the same way: once the placeholder is live the name serves a real
response, which stage 4 would otherwise read as a healthy app.

## Renewal

Auto-renew **off**: one year, then the domain lapses. Cost is bounded and the
decision recurs annually by construction. Accepted consequence — if nobody
acts, the name returns to the takeoverable pool and will resurface in the run
diff as `NEW`.

## Tests (offline, per CLAUDE.md)

Injected registrar client, recorded Namecheap XML fixtures, no live calls:

- both caps, including the partial-run case
- `ALREADY_HELD` reconcile
- `TLD_UNSUPPORTED` emits a work item rather than skipping
- `setHosts` payload contains the apex plus every observed host under it
- `--dry-run` issues no `create`
- guard: `domains.create` and the platform project-creation calls appear in
  `acquire.py` and nowhere else
- an exact-match failure on the returned domains list deletes the project
- the rate limiter paces creation (assert against an injected clock)

## Out of scope / deferred

- **Sinkhole serving** — another branch. This tool stops at "registered and
  pointed at the IP".
- **Azure / AWS / Heroku tenant slots** — later, ordered by pool frequency.
  `platforms.json` has `claim_custom_domain` / `claim_tenant_slot` /
  `claim_evidence` but no *how-to-acquire* column; that has to be invented.
- **Railway custom domains** — not built. `claim_custom_domain: false`: Railway
  requires a TXT record to confirm ownership before routing, so a dangling
  CNAME cannot be captured by anyone, us or an attacker. Nothing to defend.
- **Impact ordering**, **expiry alerting**.
- **Validating approvals against findings.** Considered and declined: the caps
  bound the spend and the registrar refuses unregistrable and re-registered
  names for free. Accepted residual risk — with acquire on cron and no
  findings join, a wrong domain in the approvals file is bought unattended, up
  to the caps, and noticed in the log afterwards. A ~10-line membership check
  against `watch/*.json` closes it if that ever stops being acceptable.
