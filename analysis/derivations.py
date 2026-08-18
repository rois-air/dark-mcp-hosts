"""D06: the card derivations ported as named query functions.

Each derivation returns a `Card(columns, rows, sql)` - `sql` is the exact
text that produced `rows`, stored as plain SQL text (not a docstring), so
D10 can render the query beside the table without re-deriving it, and so a
test can independently run it through D05's `sql.run_sql` and assert the
same rows come back.

domain_class/paas_zone are NOT stored columns (classify.py is pure Python,
vendored data only) - the suffix/zone sets it defines are compiled into SQL
CASE/LIKE text here instead of re-implemented, so the two never drift
apart. IP-literal detection is the one part of domain_class that classify.py
cannot express in SQL (`ipaddress.ip_address()` needs real parsing) - it
doesn't need to: `kind='ip'` on the seed row already carries that fact,
computed once at seed time.

stdlib sqlite3 only, no file I/O, no network - this module only ever touches
the connection it is given.
"""
import collections

from . import classify

Card = collections.namedtuple("Card", ["columns", "rows", "sql"])


def _run(conn, query):
    cur = conn.execute(query)
    columns = [d[0] for d in cur.description]
    return columns, cur.fetchall()


def _endswith_any_sql(column, suffixes):
    """`column` normalised lower/no-trailing-dot ends with one of `suffixes`
    (each already carrying its own leading dot) - the SQL form of
    `any(a.endswith(suffix) for suffix in suffixes)`."""
    norm = f"lower(rtrim({column}, '.'))"
    return " OR ".join(f"{norm} LIKE '%{suffix}'" for suffix in sorted(suffixes))


def _endswith_zone_sql(column, zones):
    """Same as `_endswith_any_sql`, for a bare zone set (no leading dot) -
    the SQL form of `any(a.endswith('.' + zone) for zone in zones)`."""
    norm = f"lower(rtrim({column}, '.'))"
    return " OR ".join(f"{norm} LIKE '%.{zone}'" for zone in sorted(zones))


def _domain_class_case_sql(authority_col="authority", kind_col="kind"):
    """Mirrors classify.domain_class's branch order exactly: IP_LITERAL (via
    the seed's own `kind` flag, not a re-derived regex) > DYNAMIC_DNS >
    PAAS_TENANT > PROVIDER_RDNS > CUSTOM_DOMAIN."""
    return (
        f"CASE "
        f"WHEN {kind_col} = 'ip' THEN 'IP_LITERAL' "
        f"WHEN {_endswith_any_sql(authority_col, classify.DYNAMIC_DNS_SUFFIXES)} THEN 'DYNAMIC_DNS' "
        f"WHEN {_endswith_zone_sql(authority_col, classify.PAAS_ZONES)} THEN 'PAAS_TENANT' "
        f"WHEN {_endswith_any_sql(authority_col, classify.PROVIDER_RDNS_SUFFIXES)} THEN 'PROVIDER_RDNS' "
        f"ELSE 'CUSTOM_DOMAIN' END"
    )


# Public alias - D09's targets.py needs the same CASE text on the host grain
# and shouldn't have to reach into another module's underscore-prefixed name
# to get it.
domain_class_case_sql = _domain_class_case_sql


def paas_zone_case_sql(authority_col="authority"):
    """The PAAS_ZONES entry `authority` matches, or NULL - mirrors
    classify.paas_zone's "longest match wins" rule (a host can end both
    '.up.railway.app' and the bare '.railway.app' zone; the CASE tries
    zones longest-first so the same one wins here as in Python)."""
    norm = f"lower(rtrim({authority_col}, '.'))"
    zones_by_len_desc = sorted(classify.PAAS_ZONES, key=len, reverse=True)
    branches = " ".join(f"WHEN {norm} LIKE '%.{zone}' THEN '{zone}'" for zone in zones_by_len_desc)
    return f"CASE {branches} ELSE NULL END"


def evidence_tier_by_target(conn):
    """The "2,113 targets answered HTTP but showed no MCP" card
    (mockup.html #funnel): highest evidence tier PER TARGET among
    NOT_MCP_UNVERIFIED rows. A target with sources at more than one tier
    (e.g. a low-tier body marker AND a high-tier Censys endpoint type) is
    counted once, at its highest tier - counting per SOURCE instead was the
    published defect (1,770/563/133 = 2,466 against 2,113 rows, an excess of
    exactly the multi-source targets)."""
    query = """
WITH tiered AS (
    SELECT i.target_id,
           MAX(CASE
                   WHEN lower(json_extract(s.value,'$.evidence')) LIKE 'high:%' THEN 3
                   WHEN lower(json_extract(s.value,'$.evidence')) LIKE 'medium:%' THEN 2
                   WHEN lower(json_extract(s.value,'$.evidence')) LIKE 'low:%' THEN 1
                   ELSE NULL
               END) AS tier_rank
    FROM inventory i, json_each(i.sources) s
    WHERE i.mcp_state = 'NOT_MCP_UNVERIFIED'
    GROUP BY i.target_id
)
SELECT CASE tier_rank WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' END AS tier,
       count(*) AS targets
FROM tiered
WHERE tier_rank IS NOT NULL
GROUP BY tier_rank
ORDER BY tier_rank DESC
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def domain_shape(conn):
    """Domain shape by distinct hostname: IP_LITERAL / DYNAMIC_DNS /
    PAAS_TENANT / PROVIDER_RDNS / CUSTOM_DOMAIN, ported from classify.py's
    vendored suffix/zone data rather than re-derived from the story prose."""
    query = f"""
SELECT {_domain_class_case_sql('authority', 'kind')} AS domain_class,
       count(DISTINCT host) AS hostnames
FROM inventory
GROUP BY domain_class
ORDER BY hostnames DESC, domain_class
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def paas_zone_by_watchlist(conn):
    """The PAAS_TENANT-by-zone card (mockup.html #funnel): every zone on
    classify.ZONE_WATCHLIST renders a row, hit or not - a zone absent from
    the table reads as "not checked". `seen_by` is derived from the arms
    actually present on the matching rows (never a hardcoded absence list -
    the corrected bug this replaces claimed workers.dev was absent from the
    seed while the registry arm alone had 344 probed / 210 open there)."""
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    query = f"""
WITH watchlist(zone) AS (VALUES {watchlist_values}),
zone_rows AS (
    SELECT w.zone AS zone, i.target_id AS target_id,
           i.mcp_confidence AS mcp_confidence, i.mcp_state AS mcp_state
    FROM watchlist w
    LEFT JOIN inventory_derived i
        ON lower(rtrim(i.authority, '.')) LIKE '%.' || w.zone
),
zone_arms AS (
    SELECT DISTINCT w.zone AS zone, i.arm AS arm
    FROM watchlist w
    JOIN inventory_derived i ON lower(rtrim(i.authority, '.')) LIKE '%.' || w.zone
),
seen AS (
    SELECT zone,
           CASE WHEN count(arm) = 1 THEN max(arm) || ' only' ELSE group_concat(arm, ' + ') END AS seen_by
    FROM zone_arms
    GROUP BY zone
)
SELECT z.zone,
       count(z.target_id) AS probed,
       sum(CASE WHEN z.mcp_confidence <> 'NONE' THEN 1 ELSE 0 END) AS mcp_present,
       sum(CASE WHEN z.mcp_state = 'MCP_OPEN' THEN 1 ELSE 0 END) AS open_count,
       coalesce(seen.seen_by, 'not seeded by any arm') AS seen_by
FROM zone_rows z
LEFT JOIN seen ON seen.zone = z.zone
GROUP BY z.zone
ORDER BY open_count DESC, z.zone
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def dark_definitions(conn):
    """The two definitions of dark, side by side (mockup.html #funnel):
    narrow (`NO_DNS`/`DANGLING_CNAME` - the name itself is gone, the
    takeover-relevant definition) and wide (adds `DEAD_A_RECORD` - a service
    merely down on a domain still registered)."""
    query = """
SELECT 'narrow' AS definition,
       count(DISTINCT CASE WHEN resolution_status IN ('NO_DNS','DANGLING_CNAME') THEN host END) AS hostnames,
       count(CASE WHEN resolution_status IN ('NO_DNS','DANGLING_CNAME') THEN 1 END) AS probe_targets
FROM inventory
UNION ALL
SELECT 'wide',
       count(DISTINCT CASE WHEN resolution_status IN ('NO_DNS','DANGLING_CNAME','DEAD_A_RECORD') THEN host END),
       count(CASE WHEN resolution_status IN ('NO_DNS','DANGLING_CNAME','DEAD_A_RECORD') THEN 1 END)
FROM inventory
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)
