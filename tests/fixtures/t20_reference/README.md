# T20 query-hardening reference — what the seed signal actually is

`query_hardening.json` is the derived, committed answer to two of T20's
claims: (1) the population is a **CORS-header leak**
(`Access-Control-Expose-Headers`/`Access-Control-Allow-Headers` naming
`mcp-session-id`), not "hosts that issued an MCP session" — only a small
minority carry a literal `Mcp-Session-Id` response header themselves; and
(2) several tempting query fields (`product`, `http.server`,
`http.headers_hash`, a `jsonrpc` keyword search) would each silently drop
most of the population if used as a filter.

## Numbers (2,298 seed records, `/data/dev/air/mcp-hits-tls.json.gz`)

    literal Mcp-Session-Id response header:              67   ( 2.9%)
    Access-Control-Expose-Headers names mcp-session-id: 1970  (85.7%)
    Access-Control-Allow-Headers names mcp-session-id:   934  (40.6%)
    http.product populated:                                0  ( 0.0%) -> 100% null
    http.server populated:                                738 (32.1%) -> ~68% null
    http.headers_hash populated:                         1359 (59.1%) -> ~41% null
    records mentioning "jsonrpc" anywhere:                152  ( 6.6%)
    http.html containing "mcp-session-id":                  0  ( 0.0%) - confirms
      `-http.html:"mcp-session-id"` is a no-op on this export, not the source
      of its cleanliness (Shodan has no header-scoped filter at all).
    honeypot-tagged records already in the TLS (port:443) export:  43
    honeypot-tagged in a 1,000-record sample of the non-TLS sibling: 987

The `Mcp-Session-Id`/CORS-token counts don't byte-match the 67/1,972/935
figures cited in prd.json's T20 description exactly (67 does; 1,970 and 934
land within 2 of the cited 1,972/935) - same tolerance-for-drift as
T21/T22's own reference scripts already note: a slightly different parse of
the raw `data` HTTP-response text vs. the two named header fields accounts
for the difference, not a different population. The 67 figure (the one T20's
acceptance criteria actually cites) reproduces exactly.

## Method

`measure_query_hardening.py` reads the raw export directly (this repo's own
`data/01_seed.json` is currently a stale 2-record `--dry-run` fixture, not
the real seed - see FINDINGS.md's "data hygiene" note - so, same as T21/T22,
this reads straight from the frozen raw export rather than through
potentially-contaminated `data/`):

- **Literal session header**: `http.headers` (Shodan's parsed header dict)
  has a `mcp-session-id` key, case-insensitive.
- **CORS-names-session-id**: a line-anchored regex over the raw `http.data`
  response text for `access-control-expose-headers:`/`access-control-allow-
  headers:`, checking whether that header's own value contains
  `mcp-session-id` - not just that the header exists, and not a substring
  search over the whole response (which would double-count a value quoted
  elsewhere in the body).
- **Field-null rates**: `http.product`/`http.server`/`http.headers_hash`
  truthiness, straight off the parsed record.
- **jsonrpc mentions**: `"jsonrpc" in json.dumps(record).lower()` - anywhere
  in the whole record, the most generous possible reading, and still only
  152/2,298.
- **Honeypot counts**: `HONEYPOT_TAG in tags` (same check as
  `darkhosts.adapters._is_honeypot`), against the TLS export in full and a
  1,000-record prefix of the non-TLS sibling (that export is large; the
  honeypot fleet already saturates the first 1,000 lines, so a full read
  buys nothing here).

Regenerate with:

    python tests/fixtures/t20_reference/measure_query_hardening.py \
        > tests/fixtures/t20_reference/query_hardening.json
