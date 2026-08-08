# Findings — dark MCP hosts from the Shodan `mcp-session-id` TLS census

**Scope:** 2,298 hosts from `shodan download 'port:443 "mcp-session-id" -http.html:"mcp-session-id"'`
(the CORS/`Access-Control-Expose-Headers` banner-leak population).
**Probed:** 2026-08-03 · **Tool:** dark-mcp-hosts 1.0.0 · machine-readable source: `out/candidates.json`
**Boundary:** detection only. Nothing was registered, claimed, purchased, or provisioned. Active
footprint was the MCP fingerprint probe + at most one GET per dark candidate + passive RDAP, all
throttled with an identifying contact User-Agent.

---

## Headline

**0 takeoverable, 0 purchasable domains.** Of 2,298 seeded hosts, 640 have gone dark, but every
dark host is either a dead subdomain under a **still-registered** parent, a **not-claimable**
dangling cloud resource (AWS ELB), or a **bare IP / cloud PTR** with no registrable name to acquire.
There is no acquirable exposure in this dataset.

**582 hosts are still live MCP servers** — confirmed by an active fingerprint match (session-id
header + JSON-RPC envelope), not just the Shodan banner. These are worth tracking: a future run
tells us if/when any go dark.

## The funnel

| Step | Count |
|---|---|
| Seed targets (unique ip:port) | 2,298 |
| Raw probe captures (incl. misses) | 38,717 |
| Classified | 2,298 |
| — ALIVE_MCP (still serving MCP) | **582** |
| — ALIVE_NOT_MCP (serves something, no MCP) | 1,076 |
| — dark: DEAD_A_RECORD | 572 |
| — dark: NO_DNS (NXDOMAIN) | 68 |
| — dark total | **640** |
| Takeover-judged (dark subset) | 640 |
| — RDAP registered | 595 |
| — RDAP inconclusive (no RDAP for TLD) | 46 |
| — RDAP unregistered → **purchasable** | **0** |
| — provider-fingerprint matches | 45 (all AWS ELB, **not claimable**) |
| **takeoverable** | **0** |

## Why nothing is actionable

- **The 45 provider-fingerprint matches are all AWS Elastic Load Balancer.** ALB hostnames embed an
  account-scoped random suffix another account cannot recreate, so a dangling CNAME to a deleted ALB
  is stale-record hygiene for the owner, **not** a third-party takeover. Reported `takeoverable:false`
  by design.
- **The 68 NXDOMAIN leads are mostly bare IPs and cloud PTRs** (`ecs-*.compute.hwclouds-dns.com`
  Huawei, Aliyun `115.29.*`/`120.*`, etc.) — seed records that never had a real vhostname. A bare IP
  going dark is not a registrable-name takeover.
- **The 572 DEAD_A_RECORDs** hold a live A record but refused/timed-out on connection. Reported
  `takeoverable:false`, `confidence:low`, flagged for manual review — a failed connection is a
  firewall/outage/other-port, not proof of abandonment.
- **All 595 dark domains with RDAP came back REGISTERED.** The dead hosts are retired subdomains under
  parents their owners still hold.

This mirrors the sibling `dark-mcp-domains` (crt.sh-seeded) conclusion: dead MCP hosts overwhelmingly
sit under registered parents, and the actionable-takeover rate is ~0.

## The LLM judgment layer

The LLM stage (Claude CLI, sonnet — narrator over the deterministic facts, never a decider) works
per-call and produces sensible verdicts, e.g.:

- `mcp.gnpartner.co.kr` → *"Still-live MCP server with a valid cert — nothing dark or actionable, just track it."* (priority low)
- a dead EC2 host → *"Formerly MCP-branded EC2 host, now dead with no fingerprint and no viable takeover path."* (priority low)

**But it is not viable at batch scale on the current account.** The calls run under
`rois@air.security` (Air Security **team subscription**, OAuth — the same account as the interactive
session), so concurrent calls hit the team rate limit and fail; even sequential calls throttle once
the quota is pressured. A full 1,224-record pass (dark ∪ live-MCP) is ~$68-equivalent and ~4h and
would compete with interactive usage. Since the deterministic headline is already **0 takeoverable**,
the LLM cannot change the conclusion — it is enrichment. **Recommended:** run the full LLM pass
opt-in/overnight (sequential, or against a separate API-console key) if per-record narration is
wanted; otherwise the deterministic output stands on its own.

## Bugs found by running on real data (both fixed, tests green)

1. **RDAP bootstrap URL was wrong** (`data.iana.org/rdap/dns.rdap.json`, which 404s → should be
   `dns.json`). The `RDAP_UNREGISTERED` lane silently never fired; unit tests missed it because they
   inject a bootstrap fixture offline. Fixed, plus fetch-once instead of per-domain. *(The 0
   purchasable result above is post-fix and real.)*
2. **Dry-run contamination.** An early `--dry-run` wrote fixture rows into the real `data/` files;
   because captures are append-only, 2 fixture hosts (TEST-NET IPs, `*.dryrun.example`) mixed into
   the real run and surfaced as a bogus "1 takeoverable Amazon S3." Purged and re-derived → 0.
   *(Follow-up worth doing: `--dry-run` should write to a temp dir, not the real `data/` paths.)*

## CORS/Origin blind spot (T22) — measured, not assumed

The seed query (`shodan download 'port:443 "mcp-session-id" -http.html:"mcp-session-id"'`)
selects for a banner that leaked the string `mcp-session-id` on a passive, no-Origin, root-path
crawl — not for "exposed MCP server." A `1.3%-observed / 25%-assumed` figure for how much MCP
exposure that banner-only read misses had been circulating as an argument. It is retired here in
favor of a measured number (full breakdown, method, and sources:
`tests/fixtures/t22_reference/README.md`):

- Of the 2,298 seed targets, **712** show real MCP endpoint proof (`tier=="high"` — a genuine
  `mcp-session-id`/`mcp-protocol-version` response header, or a JSON-RPC envelope) once stage 2
  actively probes with an Origin header at `/mcp` and friends. Only **78** of those already carried
  that same proof in Shodan's own passive banner.
- **Delta: 649 targets (28.24%)** — MCP evidence the seed query could never have produced on its
  own, this dataset's actual measured size of the blind spot.
- By seed-banner stack: Express 218/686 (31.8%), nginx 189/514 (36.8%), no-Server-header 404/1559
  (25.9%), Google Frontend 15/60 (25.0%), cloudflare 0/3, **uvicorn 0/31 (0.0%)**.
- The uvicorn number is the surprise: the CORS-gate theory (Starlette early-returns without an
  Origin header, so a Python/FastMCP host's medium-tier CORS hint never reaches a no-Origin crawl)
  is real and separately confirmed by the CORS-token-only counts in the same reference (uvicorn
  8/31 carry the hint vs. Express 685/686) — but it turns out not to be what gates the *high*-tier
  signal for this population. Every uvicorn target stage 2 proves alive already had a real
  `Mcp-Session-Id` header directly in Shodan's own root-path banner, on an apparently unconditional
  code path that CORS/Origin never touches. The blind spot this dataset actually has is concentrated
  in nginx-fronted and Express stacks, not the Python stacks the theory anticipated.

**This is large enough to require flagging every population claim below and in "The funnel" as
needing revision, rather than quietly restating them**: this measurement demonstrates that a
banner-only (no active probe) read of this population would undercount MCP exposure by ~28%, and
that undercount is not evenly distributed by stack. It does not by itself relabel any of the
582/1,076/572/68/640 counts above — those already come from the active stage-2 captures, not a
banner-only read — but they were computed against an older two-state classification (T12/T13/T14/T15
postdate this section's headline numbers); a rewrite against current data is tracked separately (T21)
and should read this section before restating any of them.

## Caveats before acting on anything here

- **DEAD_A_RECORD needs a second look** from a different network at a different time — one probe is one moment.
- **RDAP `inconclusive` is not `available`** — 46 dark hosts are on TLDs without RDAP; check WHOIS by hand if any matter.
- `observed_at` on each record is when evidence was **observed**, not when the file was written.
- **The observable darkness window is capped by Shodan's own refresh cycle.** This seed spans
  `2026-07-03` to `2026-08-02` only (see `seed_observation_window` in `out/candidates.json`'s run
  header) — a target's `days_since_last_seen` can never truthfully claim a darkness age longer ago
  than that window is wide, no matter how "dead" a host looks today.
- The 582 live-MCP hosts are a **tracking** list, not a disclosure list — they are serving normally.

## Reproduce

```
python -m darkhosts --contact you@example.org --seed mcp-hits-tls.json.gz
```

Each stage reads/writes one file under `data/`; delete a stage's output (or `--from-stage N`) to
re-run. Re-interpretation (classify/takeover/LLM) needs no network — it runs off `02_captures.jsonl`.
