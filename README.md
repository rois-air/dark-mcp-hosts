# dark-mcp-hosts

A **detection-only** reconnaissance pipeline for responsible disclosure. It
starts from a Shodan `shodan download` export of hosts whose TLS banner
leaked `mcp-session-id`, actively probes each host with MCP fingerprint
logic, decides which have gone **dark** (once served MCP, now absent), and —
for the dark subset only — assesses whether the domain looks acquirable /
vulnerable to subdomain takeover, so affected parties can be notified. An
LLM stage adds a judgment layer (is this plausibly a real MCP server?
priority? one-line verdict) on top of the deterministic facts; it never
adjudicates the facts themselves.

## Detection-only boundary

The **`darkhosts/` pipeline never registers, claims, purchases, or
provisions** any domain, bucket, app, or provider resource — not even to
"confirm" a finding. The entire active network footprint of the pipeline,
end to end, is:

- the MCP probe (stage 2) — a GET/POST per candidate host/path, exactly the
  requests an MCP client would make;
- at most **one** HTTP GET per dark candidate (stage 4, to confirm a
  provider fingerprint's not-found body);
- one RDAP lookup per dark candidate (stage 4, passive registry query);
- the injected LLM call (stage 5) — reasoning over already-collected facts,
  makes no outbound connection of its own.

No brute forcing, no port scanning, no exploitation, no authentication
attempts, no MCP tool calls. `tests/test_detection_only.py` enforces this at
the source level: it fails if any module under `darkhosts/` calls a
resource-acquiring verb (register/claim/purchase/provision/buy) as an
action, or if an outbound primitive (HTTP client, DNS resolution, `claude`
subprocess) leaks outside the stage that owns it.

Acquisition is a separate, approvals-gated tool: root-level `acquire.py` is
the **only** file anywhere in the tree permitted to spend money or create a
provider resource, driven only by an approvals file and defaulting to
`--dry-run`. `tests/test_detection_only.py` enforces that boundary too, by
scanning every other tracked file for the same resource-acquiring verbs. See
`ACQUIRE.md` for the design.

Every outbound request carries a User-Agent identifying this as security
research **with a contact address** (`config.user_agent_for(contact)`,
which refuses any contact without an `@`). `--contact` is required for
every stage that opens an outbound connection.

## How to run

```
pip install -r requirements.txt
python -m darkhosts --contact you@example.org --seed shodan_export.json.gz
```

`main()` resumes from the first missing stage intermediate; delete a
`data/0N_*` file to force that stage (and everything after it) to re-run.
Useful flags:

- `--seed PATH` — the shodan-download export. At least one seed source is
  required for stage 1; the others are `--seed-censys PATH` (a
  `censys search --streaming` NDJSON pull), `--seed-crtsh PATH` and
  `--seed-registry PATH`. They merge into one target set — a name seen by two
  sources stays one target, with both sources recorded on it.
- `--seed-registry-scrape PATH` — the multi-registry survey arm: the JSONL that
  `air/tools/registry_scrape.py` writes (one
  `{"hostname","url","source","server_name"}` per line, deduped by
  `(hostname, source)` across eight registries/directories). Distinct from
  `--seed-registry`, which reads the official registry's own API pages: this one
  keeps the per-row registry as `registry:<name>`, so a host published in four
  directories is one target carrying four sources. The current pull is 14,009
  rows → 9,769 targets, ~4,000 of them multi-registry.
- `--from-stage N` — start at stage N regardless of what already exists
- `--only-stage N` — run exactly stage N
- `--force` — ignore existing intermediates and start from stage 1
- `--dry-run` — run the whole pipeline against an offline stub
  resolver/HTTP client/LLM verdict function, with no outbound connection and
  no `claude` subprocess; writes `out/candidates.json` + `.csv` so you can
  inspect the shape of the output before ever touching the network:

  ```
  python -m darkhosts --contact you@example.org --dry-run
  ```

## Stages

| Stage | File | Input → Output |
|---|---|---|
| 1 | `darkhosts/stages/s1_seed.py` | shodan-download export → `data/01_seed.json` |
| 2 | `darkhosts/stages/s2_probe.py` | seed → `data/02_captures.jsonl` (every probe made, including misses - NOT every path x target combination; see note below) |
| 3 | `darkhosts/stages/s3_classify.py` | captures → `data/03_state.json` (pure classification) |
| 4 | `darkhosts/stages/s4_takeover.py` | dark subset → `data/04_verdicts.json` |
| 5 | `darkhosts/stages/s5_llm.py` | dark ∪ ALIVE_MCP → `data/05_llm.json` |
| 6 | `darkhosts/stages/s6_output.py` | all of the above → `out/candidates.json` + `.csv` |

Collection (stage 2, network) and interpretation (stages 3+, pure) are
split on the `captures.jsonl` boundary: raw captures are immutable and
append-only, so re-interpreting after a rule tweak is "delete a derived
file and re-run" with zero network.

**`02_captures.jsonl` is an early-exit walk, not a path x target grid.** A
target's walk stops the moment a high-tier capture is found (or a hard TCP
failure occurs), so a missing capture for some path is not evidence that
path was absent - only that the walk stopped before reaching it. As of T33
this is exhaustive over registry-supplied paths but still early-exit over
the PRIMARY_PATHS/LEGACY_PATHS defaults. Measured: on snapshot
2026-08-17-registry-scrape-9764 only 4,168 of 9,764 targets carry a `/`
capture at all - a Censys/registry overlap analysis that assumed otherwise
found 4,884 of 9,762 registry names missing a `/` capture and had to
re-probe root separately. Any secondary analysis over this file (including
stage 4's own representative-body selection) inherits the same bias.


## Obtaining a seed export

The seed export happens **outside this tool** — the repo only ingests the file `shodan download`
produces, so no code path here can spend query credits. Three rules, each measured:

1. **`shodan count` first, always**, and pass `--limit` sized to what it reported. `shodan
   download` bills `ceil(results / 100)` query credits.
2. **Keep `port:443`.** Shodan has no header-scoped filter, so dropping it pulls in the non-TLS
   honeypot fleet wholesale.
3. **Never anchor on `product:`, `http.server:`, `http.headers_hash:` or a `jsonrpc` keyword** —
   each is null or absent for most of this population. Filter honeypots offline instead
   (`--drop-honeypots`, on by default).

The measurements behind all three, and what the seed signal actually is (a **CORS-header leak**,
not "hosts that issued an MCP session"), are documented in air — see below.

## Before you disclose

- **RDAP `INCONCLUSIVE` is not "safe to ignore."** It means the TLD has no RDAP service or the
  lookup failed — not that the domain is unregistered. Never downgrade a candidate on it.
- **`DEAD_A_RECORD` needs a second look** from a different network at a different time. One probe
  is one moment.
- **`MCP_AUTH_PROTECTED` is not a finding.** It is a correctly-secured server. Tracking list, never
  a disclosure list.
- **Confirm every purchasable domain with the registrar before notifying anyone.** RDAP and
  provider fingerprints are strong signals, not guarantees, and this tool will never claim anything
  to verify one for you.

## Documentation

**All analysis, per-stage reference, and census results live in `/data/dev/air/docs/`** — start at
its index, which describes each stage and links the document for it. Nothing analytical is kept in
this repository: this doc set carries host-level census results, which do not belong in a
repository that may be shared.

| For | Read |
|---|---|
| The pipeline, stage by stage, and the run ledger | `/data/dev/air/docs/README.md` |
| What every field and state name means | `/data/dev/air/CONTEXT.md` |
| Why this probes third parties at all | `/data/dev/air/docs/adr/0002-detection-only-census-wide-probe.md` |
| The headline exposure result | `/data/dev/air/docs/findings.md` |
| Seed rules, blind spots, credit sizing | `/data/dev/air/docs/stages/1-seed.md` |
| The probe on the wire, and the classifier | `/data/dev/air/docs/stages/2-probe-and-classify.md` |
| Takeover lanes, RDAP, platform fingerprints, CT | `/data/dev/air/docs/stages/3-takeover.md` |
| LLM layer and output shape | `/data/dev/air/docs/stages/4-results.md` |

`CLAUDE.md` (agent conventions) and this file are the only documentation kept here, because they
have to travel with the code.
