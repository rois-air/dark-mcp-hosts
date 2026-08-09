# T23 reference: the two CT queries that pay

`prd.json`'s T23 story records the real, already-measured ground truth for
Certificate Transparency over the PaaS tier:

- 56 real PaaS-hosted MCP endpoint hostnames from the official registry,
  looked up by exact name on crt.sh's Postgres replica: **52 have zero
  certificates in CT, ever.** Recall on this population is 7%.
- The 4 exceptions are all Cloudflare Pages (the one PaaS tier with a
  per-project cert, not a shared wildcard).
- Positive controls confirming the method still works when a name *is* in
  CT: `server.smithery.ai` (40 certs), `mcp.pipeboard.co` (38),
  `mcp.senzing.com` (12).
- The two CT queries that actually pay: the `svc.mcp-<uuid>.fly.dev` cluster
  (266 names in a 60,000-cert sample of >=200,000) and `*mcp*.pages.dev`
  (44 names).

None of that live crt.sh data is reachable from this checkout (no live
network in this environment, and CLAUDE.md's detection-only footprint never
includes an unbounded CT crawl anyway). `flydev_cluster.json` and
`pages_dev.json` in this directory are **synthetic** crt.sh-JSON-shaped
results (`generate_ct_fixtures.py`, deterministic, no live call), built at
the exact story-cited scale (266 / 44 matching names) plus a couple of decoy
rows that must NOT match, so `adapters.flydev_mcp_cluster` /
`adapters.pages_dev_mcp`'s parsing and filtering logic is provably correct at
that scale - the hostnames themselves are placeholders, not the real
tenant names (which this project never enumerates beyond these two clusters
regardless).

The 56/52/4 registry ground truth and the three positive-control cert counts
are recorded directly in `FINDINGS.md` as measured context (per prd.json's
own T23 text) - there is no fixture for them here because there is no parser
exercising that population; it is declarative research fact, not code.
