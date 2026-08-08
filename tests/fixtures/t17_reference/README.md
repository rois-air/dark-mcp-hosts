# T17 attribution reference

`attribution_reference.json` is the golden output of
`darkhosts.stages.s2b_attribution`'s pure (zero-request) functions run over the
real, gitignored `data/02_captures.jsonl` - same "frozen baseline, skip loudly
on drift" pattern as `tests/fixtures/t12_reference/`.

    BASELINE 02_captures.jsonl line count: 58450

Regenerate with `python3 generate_attribution_reference.py` (run from the repo
root, or anywhere - it resolves its own paths) whenever the live capture file's
line count changes; bump `BASELINE_LINES` in `tests/test_s2b_attribution.py` to
match, in the same commit.

## Grouping: target_id, not (ip, port)

T17's own prose cites `736` targets leaking a `resource_metadata` value, `484`
distinct URLs, `439` distinct hostnames, and `266` in RFC 9728 path-suffixed
form - measured by the story's own reference script (`attrib.py`, discovery-
research scratchpad) grouping captures by **`(ip, port)`**, the pre-T16
identity. T16 already proved that grouping wrong for exactly this reason (it
collapses every real vhost sharing one IP into a single target - "the one-
live-host-wins collapse... hid dev.dsw.ninja") and re-keyed s3/s4/s5/s6 onto
`target_id_for_capture` (host-based). Stage 2b groups the same way for
consistency with the rest of the post-T16 pipeline.

Both numbers are real and independently verified against the actual
`data/02_captures.jsonl` on disk:

| metric | (ip, port) grouping (T17 prose) | target_id grouping (this fixture) |
|---|---|---|
| targets with `resource_metadata` | 736 | 559 |
| distinct URLs | 484 | 484 |
| distinct hostnames | 439 | 439 |
| path-suffixed URLs | 266 | 266 |

The URL/hostname/path-suffix counts are properties of the raw header values
alone, so they're grouping-independent and match the story's cited figures
**exactly** - that's the harvest *logic* ported faithfully. Only the
per-target-count (736 vs 559) moves, because target_id splits what `(ip,
port)` used to wrongly merge. Using the corrected grouping is a deliberate
choice, not a drift: a target-level count under the collapsed key would double
count every real vhost that shares an IP with another. `2,300` distinct
`(ip,port)` pairs vs `2,528` distinct `target_id`s in the current capture file
confirms the split is real, not an artifact of the 58,448 -> 58,450 line growth
between when T17's prose was measured and this fixture was generated.

## What's committed vs. what's asserted

- `harvest_stats`, `attribution_queue_size`, `wellknown_queue_size`: asserted
  by literal equality in `tests/test_s2b_attribution.py` when the baseline
  matches (skip loudly otherwise) - these are deterministic, offline
  derivations of the same capture file, same contract as T12's golden.
- `attribution_queue` / `wellknown_queue` (the full lists): committed for
  human inspection and regenerate byte-identically from the generator, but
  the test only checks their lengths plus a handful of structural invariants
  (queue ordering, per-target cap) - the exact membership is a function of
  whatever real hosts happened to leak a hint in this environment's capture
  history, not a property T17 asks to be pinned by name.
