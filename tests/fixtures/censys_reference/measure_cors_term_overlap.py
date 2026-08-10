"""Why the broad Censys query keeps all three MCP header terms.

Answers one question the T20 reference does not: how much do the
Access-Control-Expose-Headers / Access-Control-Allow-Headers / literal
Mcp-Session-Id terms OVERLAP? A term that is a subset of another is dead
weight in the query; a term that is near-disjoint is load-bearing.

Reads the raw export directly, same precedent (and same reason) as T20/T21/T22's
own reference scripts: this repo's data/ has been a --dry-run fixture at times,
so the frozen export is the honest input. Offline, no network, not collected by
pytest (no test_ prefix) - run it by hand:

    python tests/fixtures/censys_reference/measure_cors_term_overlap.py

The expose/allow totals it prints must reproduce T20's own 1,970 (85.7%) and
934 (40.6%). If they don't, the extraction broke and every other number here
is void - the `data` field is TOP-LEVEL on a Shodan record, not http.data,
which is exactly the mistake that produced a spurious all-zero run first time.
"""
import gzip
import json
import re

TLS_EXPORT = "/data/dev/air/mcp-hits-tls.json.gz"

# Line-anchored over the raw response text, then checking that header's OWN
# value - not a substring search over the whole response, which would
# double-count the token quoted somewhere in a body. Same shape as T20's.
_EXPOSE_RE = re.compile(r'^access-control-expose-headers:\s*(.*)$', re.I | re.M)
_ALLOW_RE = re.compile(r'^access-control-allow-headers:\s*(.*)$', re.I | re.M)

TOKEN = "mcp-session-id"


def _names_session(pattern, data):
    m = pattern.search(data)
    return bool(m and TOKEN in m.group(1).lower())


def measure(path=TLS_EXPORT):
    counts = dict(
        records=0, expose=0, allow=0, both=0, allow_only=0, expose_only=0,
        neither_cors=0, literal=0, literal_no_cors=0,
    )
    with gzip.open(path, "rt") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            counts["records"] += 1

            data = rec.get("data") or ""
            expose = _names_session(_EXPOSE_RE, data)
            allow = _names_session(_ALLOW_RE, data)
            headers = (rec.get("http") or {}).get("headers") or {}
            literal = TOKEN in {k.lower() for k in headers}

            counts["expose"] += expose
            counts["allow"] += allow
            counts["both"] += expose and allow
            counts["allow_only"] += allow and not expose
            counts["expose_only"] += expose and not allow
            counts["neither_cors"] += not expose and not allow
            counts["literal"] += literal
            counts["literal_no_cors"] += literal and not expose and not allow
    return counts


if __name__ == "__main__":
    c = measure()
    n = c["records"]
    pct = lambda k: f"{c[k] / n:.1%}" if n else "n/a"

    print(f"records                        {n}")
    print(f"expose names mcp-session-id    {c['expose']:>5}  {pct('expose')}   (T20: 1970 / 85.7%)")
    print(f"allow  names mcp-session-id    {c['allow']:>5}  {pct('allow')}   (T20:  934 / 40.6%)")
    print(f"both                           {c['both']:>5}")
    print(f"ALLOW ONLY (expose absent)     {c['allow_only']:>5}  {pct('allow_only')}"
          "   <-- marginal recall of the Allow term")
    print(f"expose only                    {c['expose_only']:>5}")
    print(f"neither CORS header            {c['neither_cors']:>5}")
    print(f"literal Mcp-Session-Id header  {c['literal']:>5}")
    print(f"  ...of which no CORS hint     {c['literal_no_cors']:>5}"
          "   <-- why the literal term is not redundant")

    # The two claims censys_seed.json rests on. Assert them so a silent
    # regression in the extraction can't quietly rewrite the justification.
    assert c["expose"] == 1970 and c["allow"] == 934, "extraction broke - see module docstring"
    assert c["allow_only"] == 253, c["allow_only"]
    assert c["literal_no_cors"] == 66, c["literal_no_cors"]
    print("\nOK - reproduces T20, and both disjointness claims hold.")
