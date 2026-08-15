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

This tool **never registers, claims, purchases, or provisions** any domain,
bucket, app, or provider resource — not even to "confirm" a finding. The
entire active network footprint, end to end, is:

- the MCP probe (stage 2) — a GET/POST per candidate host/path, exactly the
  requests an MCP client would make;
- at most **one** HTTP GET per dark candidate (stage 4, to confirm a
  provider fingerprint's not-found body);
- one RDAP lookup per dark candidate (stage 4, passive registry query);
- the injected LLM call (stage 5) — reasoning over already-collected facts,
  makes no outbound connection of its own.

No brute forcing, no port scanning, no exploitation, no authentication
attempts, no MCP tool calls. `tests/test_detection_only.py` enforces this at
the source level: it fails if any stage calls a resource-acquiring verb
(register/claim/purchase/provision/buy) as an action, or if an outbound
primitive (HTTP client, DNS resolution, `claude` subprocess) leaks outside
the stage that owns it.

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

## Obtaining a seed export

The seed export itself (a `shodan download`) happens outside this tool — this repo
only ingests the file it produces. Before running one:

1. **Always `shodan count` (or `GET /shodan/host/count`) the query first**, and record
   the total. `shodan download` bills `ceil(results / 100)` query credits
   (`config.shodan_download_credit_cost`) — the current seed query
   (`port:443 "mcp-session-id" -http.html:"mcp-session-id"`) returns 2,298 results,
   costing ~23 of a Membership's 100 monthly credits; an unbounded 80,000-result query
   would cost ~800. Pass `--limit` sized to what the count call reported.
2. **Keep `port:443`.** Shodan exposes no header-scoped filter (`http.header`/
   `http.response_headers` don't exist), so a query without `port:443` pulls in the
   non-TLS honeypot fleet wholesale (measured: 987 of a 1,000-record sample of the
   `port:80` sibling export are honeypot-tagged — see
   `tests/fixtures/t20_reference/README.md`).
3. **Don't anchor a query on `product:`, `http.server:`, or `http.headers_hash:`** —
   null for 100%/~68%/~41% of this population respectively — or on a `jsonrpc`
   keyword (only 152 of 2,298 records mention it anywhere, not even a superset of the
   CORS signal). Filter honeypot-tagged records offline instead (`--drop-honeypots`,
   on by default) rather than paying for a plan tier just for Shodan's `filter:`
   operator — the `tags` field is already in every download.

See FINDINGS.md's "Shodan query hardening and pre-purchase sizing" section for the
full measurement behind these rules, including why the population is a **CORS-header
leak** (`Access-Control-Expose-Headers`/`Access-Control-Allow-Headers` naming
`mcp-session-id`) and not "hosts that issued an MCP session" — only 67 of 2,298 seed
records carry a literal `Mcp-Session-Id` response header themselves.

## Stages

| Stage | File | Input → Output |
|---|---|---|
| 1 | `darkhosts/stages/s1_seed.py` | shodan-download export → `data/01_seed.json` |
| 2 | `darkhosts/stages/s2_probe.py` | seed → `data/02_captures.jsonl` (every probe, including misses) |
| 3 | `darkhosts/stages/s3_classify.py` | captures → `data/03_state.json` (pure classification) |
| 4 | `darkhosts/stages/s4_takeover.py` | dark subset → `data/04_verdicts.json` |
| 5 | `darkhosts/stages/s5_llm.py` | dark ∪ ALIVE_MCP → `data/05_llm.json` |
| 6 | `darkhosts/stages/s6_output.py` | all of the above → `out/candidates.json` + `.csv` |

Collection (stage 2, network) and interpretation (stages 3+, pure) are
split on the `captures.jsonl` boundary: raw captures are immutable and
append-only, so re-interpreting after a rule tweak is "delete a derived
file and re-run" with zero network.

## Resolution status meanings

- `ALIVE_MCP` — a probe graded high-tier: still a live MCP server, not dark.
- `ALIVE_NOT_MCP` — something answered HTTP, but not with an MCP signal.
- `NO_DNS` — every candidate host is NXDOMAIN/NO_RECORDS. Dark.
- `DANGLING_CNAME` — a CNAME chain exists but its final target doesn't
  resolve. Dark, and often the most actionable takeover lead.
- `DEAD_A_RECORD` — DNS resolves, but every connection attempt failed.
  Dark, flagged for manual review.
- `INCONCLUSIVE` — SERVFAIL/timeout only. **Never** treated as dark; routed
  to review, not the candidate list.

## Verdict meanings (dark subset only)

- `method: RDAP_UNREGISTERED` — the registrable domain itself is
  unregistered per RDAP → the whole domain is purchasable. `takeoverable:
  true`, `confidence: high`, needs no further manual confirmation.
- `method: PROVIDER_FINGERPRINT` — the final CNAME target matches a known
  hosting platform's takeover fingerprint. `confidence: high` when a
  confirming body GET also matched, `medium` otherwise; `not_claimable`/
  `manual` platforms are always `takeoverable: false` even on a full match.
- `method: NONE` — neither lane confirmed anything (typically a
  `DEAD_A_RECORD` that just refused every connection). `takeoverable:
  false`, `confidence: low`, flagged for manual review.

## Before you disclose

- **RDAP `INCONCLUSIVE` is not "safe to ignore."** It means the TLD has no
  RDAP service, or the lookup itself failed — not that the domain is
  registered. Don't downgrade a candidate's priority on the strength of an
  inconclusive RDAP result alone.
- **`DEAD_A_RECORD` needs a second look.** A refused connection can mean
  the service moved, is firewalled, or is just temporarily down — not
  necessarily abandoned. Treat these as leads to review, not confirmed
  takeovers.
- **Confirm every purchasable domain with the registrar before notifying
  anyone.** RDAP and provider fingerprints are strong signals, not a
  guarantee — registration state can change between the probe and your
  read of the output, and this tool will never purchase or claim anything
  to verify it for you.
