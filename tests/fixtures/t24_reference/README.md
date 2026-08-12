# T24 reference: a Censys `search --streaming` seed page, scrubbed

`censys_hosts.jsonl` is what `censys search '<union query>' --max-pages -1 --streaming`
writes: one `{"host": {...}}` object per line, plain NDJSON (no gzip).

It is **structure copied from a real authenticated pull, never its hosts**. Every
address is inside `203.0.113.0/24` (TEST-NET-3, RFC 5737) and every name ends in
`.example` (RFC 6761), matching the disclosure discipline `FINDINGS.md` already
follows. Nothing here was fetched at import time and no test makes a live call.

The structure that *is* copied verbatim, each of it measured against the real pull
(`data/censys-mcp-hits.jsonl`, 4,239 hosts, gitignored) and each of it something the
adapter has to survive:

| line | what it exercises |
|------|-------------------|
| `203.0.113.10` | `service_count: 4` with **one** `matched_services` entry - only the matched service may become a target. Carries `dns.names`, a per-service `cert.names` (with a wildcard to filter), and both `Content-Length` **and** `content-length` in one header map. |
| `203.0.113.20` | No `matched_services` at all (89% of the real union pull - see below), evidence only from an `endpoint_type: "MCP"` endpoint that has **no `http` sub-object**. No usable name -> ip-target. |
| `203.0.113.30` | A `matched_services` entry with **no `port`** (measured: 11 of 575 real entries), plus a non-canonical `MCP-Session-Id` header key and an underscore-cased `x_content_type_options`. |
| `203.0.113.40` | A `HONEYPOT` label - dropped offline, counted into `stats["dropped_honeypots"]`. |
| `203.0.113.50` | A cert whose `names` mix a real name, a wildcard, a cloud-PTR generic and `localhost` - the shared name filter must keep exactly one. Also the name the Shodan-merge test collides on. |
| `203.0.113.60` | Evidence only from a CORS `Access-Control-Expose-Headers: mcp-session-id` response header (the single largest bucket in the real pull: 3,489 of 4,239 hosts). |

Two measurements from the real pull that shaped the adapter and are worth keeping
next to the fixture:

- **`matched_services` is not always there.** It is present on 500 of the 4,239 hosts
  in the union pull, and on 226/226 and 500/500 of the two smaller paged pulls -
  i.e. it comes and goes with how the pull was run, not with the host. The adapter
  therefore falls back to selecting services by *response-level* MCP evidence
  (`endpoint_type: MCP`, an `Mcp-Session-Id`/`Mcp-Protocol-Version` response header,
  a CORS header naming one, or an `mcp-session-id`/`modelcontextprotocol` body term).
  That fallback covers 4,234 of 4,239 hosts and picks exactly one service for 3,719
  of them. Path is never evidence.
- **`endpoint.hostname` is always the host IP** - 0 non-IP hostnames across every
  endpoint of all 4,239 hosts. The adapter still reads it first (and still skips it
  when it equals the IP), it just never contributes a name in practice; the names
  come from `dns.names` (2,515 hosts) and `cert.names` (3,363 hosts).
