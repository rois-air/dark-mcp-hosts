# FINDINGS.md — moved

The census findings for this pipeline are maintained in the air research repository, not here:

- **Headline result and honest limits** — `/data/dev/air/docs/findings.md`
- **Per-stage detail, and the run ledger that stamps every number to a run** —
  `/data/dev/air/docs/README.md`

The 2026-08-09 revision of this file, and the 2026-08-03 one before it, remain in this repo's git
history (`git log --follow FINDINGS.md`). Every measurement they carried was migrated whole into
the stage docs above — the takeover-lane mechanism and the T23/T26 Certificate Transparency
censuses into `stages/3-takeover.md`, the T20 seed-query hardening into `stages/1-seed.md`, and the
T22 CORS/Origin blind spot plus the instrument error bar into `stages/2-probe-and-classify.md`.

It is not maintained here because this repository may be shared, and host-level census results
should not travel with the code.
