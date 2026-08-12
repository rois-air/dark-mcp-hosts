# Adapting the pipeline to a Censys seed — plan only, nothing implemented

Companion to `censys_seed.json` (the translated query). This is the survey of what
a `censys_export` adapter would touch. Written after reading the current code, so
the "no change needed" claims below are verified, not assumed.

## What does NOT need to change (verified)

- **Stages 2, 3, 4, 5, 6.** They consume `target_id` / `authority` / `port` /
  `connect_ips` / `paths` and nothing else source-specific. T16 already re-keyed the
  pipeline on `(authority, port)`.
- **`s6._source_coverage`** is a generic groupby over `sources[].source`
  (`s6_output.py:200`). A new source name appears in the run header's
  `source_coverage` with zero code changes.
- **Seed `meta`.** Grepped every stage: **no downstream stage reads seed `meta` at
  all**. It is carried for reporting only, so a Censys-shaped meta dict cannot break
  a schema contract. Keep the key *names* aligned with `_meta()` anyway, because
  `merge_targets` shallow-merges meta across sources and mismatched names would
  silently double up (`org` vs `autonomous_system.name`).
- **`_open_lines`** already branches on `.gz` vs plain, and `censys search --streaming`
  emits plain NDJSON. No decompression work.
- **`merge_targets` / target identity.** A name seen by both Shodan and Censys
  collapses to one target with two `sources` entries — the existing merge already does
  this for shodan∪crtsh∪registry.
- **Detection-only footprint.** Unchanged: stage-2 probe + one GET per dark candidate.
  Stage 1 stays offline ("fetch it yourself, hand s1 the file"), so
  `LIVE_STAGES_NEEDING_CONTACT` stays `{2, 4}` and the no-network-at-import guard
  stays green.

## The real work

1. **`adapters.censys_export(path)`** — the one new function, plus an `ADAPTERS` dict
   entry. Two record shapes to handle, and they are genuinely different:
   - **host record**: one JSON object per *host*, with a nested `services[]` array —
     not Shodan's one-line-per-service. Fan-out is therefore per
     `(host, service, endpoint)`, one extra loop level versus `shodan_export`.
   - **web record**: natively keyed on `(hostname, port)` — i.e. already a
     `kind="name"` target with **no fan-out at all**. This is the shape the pipeline
     wants; the host record is the awkward one.

2. **Name extraction must NOT route through `mcp_scanner.cert_names()`.** That
   function exists specifically to decode Shodan's backslash-escaped ASN.1 SAN blob
   out of `ssl.cert` (`MCP-Scanner/mcp_scanner.py:182-208`). Censys returns clean
   cert-name arrays, so feeding it a Censys record gets nothing. Read the names
   directly and keep the existing `_usable_names` **filters** (junk, IP literals,
   wildcards, `_CLOUD_PTR_SUFFIXES`) — those are source-independent and are what make
   each survivor a plausibly-registrable name. Factor the filter loop out of
   `_usable_names` and let both adapters call it; do not duplicate the suffix lists.

3. **`sources[].observed_at`** must map to the Censys scan/update timestamp. This one
   has teeth: `s6._days_since_last_seen` and the whole darkness-window bound read it.

4. **Wire it up** — `s1_seed.run(censys_path=...)`, a `--seed-censys` CLI flag, and
   add it to `cli.py:313`'s "at least one of" validation. Mechanical, ~6 lines,
   mirroring `--seed-registry`.

5. **Honeypots**: keep dropping them offline in `_is_honeypot`. Censys's label
   vocabulary is unverified (see `censys_seed.json` → `field_translation`), and the
   offline drop is free either way. Feed the count into the same
   `stats["dropped_honeypots"]` out-param so the run header stays truthful.

## The one non-mechanical consequence

**The darkness window becomes per-source.** FINDINGS.md currently bounds every
darkness-age claim by *Shodan's* refresh cycle (2026-07-03..2026-08-02, ~30 days) and
says a target's darkness age "can never truthfully exceed that window's width." A
Censys seed has its own, different observation window. `_sources_observed_at` takes
the **latest** timestamp across sources, which is the right choice per record — but
`_seed_window` then reports one min/max pair spanning both sources, and the FINDINGS
caveat as written would silently become wrong for merged targets. Make the window
per-source in the run header before anyone reads a mixed-seed darkness age.

## Sequencing

Two stories, not one:

- **A** — `censys_export` + wiring + fixtures, seeded from a saved smoke-test page
  (`--page-size 10 --max-pages 1`). Offline-testable the moment one real page exists;
  this is what unblocks everything and it needs a real page to be honest about the
  record shape rather than guessing from docs.
- **B** — per-source darkness window + the FINDINGS caveat rewrite. Independent of A,
  and worth doing before any mixed-seed run is published.

Do **not** start A from the documented schema alone. The record shape, header casing,
and hyphen tokenization are all listed as unvalidated in `censys_seed.json`; one
authenticated 10-record page settles all three, and building the adapter against
guesses would burn more time than waiting for it.
