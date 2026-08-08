# T16 registry-adapter reference — synthetic frozen page

`registry_page.json` is a **synthetic** stand-in for a
`registry.modelcontextprotocol.io/v0/servers?version=latest` page, built by
`generate_registry_page.py` (deterministic, no network, no random — rerun it
to regenerate byte-identical output).

## Why synthetic, not a real crawl

prd.json's T16 acceptance criteria ask for "a FROZEN fixture page of a
version=latest crawl" but are explicit that the crawl's own headline figures
(8,037 distinct hostnames, 886 on a PaaS suffix) are "recorded-2026-08-07
context from a LIVE registry crawl" that must **never** be re-derived or
equality-asserted in a test — the registry grows daily and re-crawling
inside a test would violate the offline rule. This repo (and its siblings
dark-mcp-domains, MCP-Scanner, and `/data/dev/air`) has no committed or
cached real crawl to freeze a page from. So this fixture exercises the
**parser properties** the criteria mark as hard assertions — hostname
dedup, PaaS classification, template-brace filtering — at the *scale* the
story cites, using synthetic hostnames instead of the real ones:

- `gateway.pipeworx.io` at exactly **1,311** URL rows (story-cited figure),
  each a distinct path — proves the merge-by-`target_id` dedup holds at
  that literal scale, not just the 20-row scale the pre-existing
  hand-written tests in `test_s1_seed.py` covered.
- `server.smithery.ai` at **216** rows (also story-cited).
- one tenant hostname per entry in `adapters.PAAS_SUFFIXES` (15 suffixes),
  to exercise PaaS classification across every recognized suffix, not just
  one.
- 5 plain custom hostnames (never PaaS).
- 3 URLs carrying a `{...}` template placeholder — must contribute zero
  targets.
- one stdio-only entry (`packages[]`, no `remotes[]`) and one entry whose
  only remote is `type: stdio` — both must contribute zero targets.

## Expected result of `s1_seed.run(registry_path=...)` over this fixture

- exactly **22** targets: 1 (pipeworx) + 1 (smithery) + 15 (PaaS tenants) +
  5 (custom) — no placeholder, no stdio-only entry ever becomes a target.
- `gateway.pipeworx.io:443` has `len(paths) == 1311`.
- `server.smithery.ai:443` has `len(paths) == 216`.
- exactly the 15 PaaS-tenant targets carry a non-null `meta.paas_suffix`;
  the 5 custom-hostname targets carry `meta.paas_suffix is None`.
- no `target_id` anywhere contains `{`.

See `tests/test_s1_seed.py::test_registry_frozen_page_scale_and_paas_classification`
(and its sibling assertions) for the literal checks.
