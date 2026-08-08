# T21 reference derivation — funnel.json

`funnel.json` is the committed, derived answer to T21's mandate: "re-derive
every funnel number from the current data files and state the derivation
date and the capture count they were computed from." It replaces the stale
funnel FINDINGS.md (2026-08-03) reported after the T14-T17 probe-ladder and
multi-source-seed changes rewrote what's on disk.

## Why not just read `data/03_state.json` / `04_verdicts.json` directly

On this checkout, `data/01_seed.json` and `data/03_state.json` are stale
relative to `data/02_captures.jsonl` (66 MB, append-only, the one file every
later stage can safely re-derive from with zero network): `01_seed.json`
holds 2 records — almost certainly a `--dry-run`/test run that wrote into
the real `data/` path (the exact class of bug `progress.txt`'s T15/T16
verifier notes already flag) — while `03_state.json` holds 2,300 records
computed under an older, pre-target_id-keying version of `s3_classify.py`.
Re-running the **current** `s3_classify.run()` purely over
`02_captures.jsonl` (no network, no code change, matches CLAUDE.md's
"re-interpretation must be possible with zero network") gives a different,
larger count — 2,528 targets — because T16's target_id keying correctly
splits vhosts that used to be collapsed onto one `(ip, port)` key. This is
the number `funnel.json` reports; it is **not** comparable to the frozen
2,298-target T12 golden (`tests/fixtures/t12_reference/`), which is
`(ip, port)`-keyed by design and frozen for a different purpose (a
regression golden, not a live count).

`data/04_verdicts.json` (RDAP + provider-fingerprint) and `05_llm.json` were
**not** regenerated — regenerating them would mean new RDAP/LLM calls,
which this story has no mandate to make (CLAUDE.md: "never re-probe /
re-resolve / re-call the LLM when a cached intermediate covers the
record"). They're read as-is, with one adjustment: `4A` below.

## `4A` — one takeover verdict is known test contamination, still present

`old.dryrun-dark.example` / `203.0.113.20` (a reserved TEST-NET-3 address
and a reserved `.example` name) sits in `data/04_verdicts.json` with
`takeoverable: true`. This is the exact dry-run-wrote-into-real-`data/` bug
the 2026-08-03 FINDINGS.md already documented as "purged and re-derived →
0" — except it evidently was not actually purged from the file on disk (a
later dry-run/test run likely re-introduced it). `derive_findings.py`
excludes it by IP/suffix before computing `takeoverable_clean` and reports
it separately as `flagged_contamination` rather than either trusting it or
silently dropping the discrepancy.

## One real takeoverable candidate

After excluding the contamination record, exactly one real dark target
verdicts as `takeoverable: true` (`platform: "Azure VM"`, `confirmation:
target_nxdomain`, `confidence: medium`) — a dangling Azure Cloud Service DNS
label (`*.cloudapp.azure.com`) that currently resolves NXDOMAIN while a
near-identical hostname on the same IP is still live and serving MCP.
Deliberately **not** named here or in `funnel.json` — a specific real
takeover candidate is disclosure material, not a reusable test fixture that
outlives this one run committed to git history. It's named in FINDINGS.md
(a findings report, which is where this exact kind of result belongs per
this project's whole purpose) and left in `out/candidates.json` for
follow-up. `funnel.json` carries only the aggregate
(`takeover_verdicts.takeoverable_clean` / `.clean_takeoverable_platforms`).

## Regenerate

```
python tests/fixtures/t21_reference/derive_findings.py > tests/fixtures/t21_reference/funnel.json
```

Reads two sources, **neither committed**:
- `/data/dev/air/mcp-hits-tls.json.gz` (2,298 lines) — the raw
  `shodan download` export, for seed-level facts (honeypot tags, the
  `_shodan.options.hostname` crawl-mode flag, hostname/domain-derived cert
  and PTR name classification, the observation-window timestamps).
- `data/02_captures.jsonl` / `data/04_verdicts.json` (real, gitignored,
  from an actual `--contact`-bearing live run) — for the current
  classification and (adjusted) takeover verdicts.

## Baseline coupling

Both sources are frozen at generation time (2026-08-09). `data/02_captures.jsonl`
grows on every re-probe (append-only). Regenerating this fixture after a
real re-probe is a deliberate act in its own commit, same rule as
`t12_reference`/`t15_reference`/`t22_reference` — never bundled into a
behavior change.

    BASELINE 02_captures.jsonl line count: 58450
    BASELINE mcp-hits-tls.json.gz line count: 2298

## Method notes / known imprecision

- `seed.cert_name_kind` classifies each seed record's Shodan `hostnames` +
  `domains` fields (not TLS cert SANs — including those pulled the
  real-domain bucket up to 1,874/2,298 and diverged further from a sane
  reading of "has this record ever had a real vhost name", since a cert's
  SAN list routinely includes wildcard/apex names Shodan's own hostname
  crawl never resolved). Precedence real_domain > ec2_ip_ptr >
  cloud_generated (a record with a real vhost name *and* an AWS PTR name
  alongside it — the common case for EC2-hosted MCP servers with their own
  domain — is a real domain, not "PTR only"). This is a best-effort
  reproduction of prd.json's T16 description's cited 1,265/705/221/107
  split, not a byte-exact replay of whatever script originally produced
  those numbers (unavailable — see prd.json T17's own note on the
  `attrib.py` scratchpad script for the general pattern of citing
  since-run-once figures as documented context): this derivation gets
  1,264/764/163/107. nameless matches exactly; the vendor identity split
  differs while the real vs. non-real split is within 1.
- `dark_age_days_vs_window_end` answers a related but distinct question
  from prd.json's T21 prose ("21 dark targets seen alive one day before the
  probe"): it's `(seed_observation_window.end − this record's own Shodan
  timestamp)`, over the *current*, corrected dark set — not the 640-target
  dark set the original prose was computed against. Read it as "how close
  to the end of Shodan's own observation window was this record last seen
  alive", which is the fact that actually bounds the darkness claim.
