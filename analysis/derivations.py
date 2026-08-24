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


#  Every seed evidence string is either "<tier>: <description>" (shodan,
#  most censys entries) or a fixed description with NO tier prefix at all
#  (crt.sh/censys_web/registry adapters - see darkhosts/adapters.py). A
#  filter that only recognised the first shape (`WHERE tier_rank IS NOT
#  NULL`) silently dropped every row of the second: on the live DB the two
#  largest evidence classes in the whole census - the censys_web aggregate
#  marker (12,627) and the registry-survey listing (9) - carry no tier
#  prefix and were dropped entirely, understating the card's own population
#  7.9x under a heading that claims to account for it. `_DESCRIPTION_CASE_SQL`
#  is the single source of both the tier rank AND a human description, kept
#  as one CASE ladder so a new marker pattern is added in one place; its
#  final ELSE is a named catch-all bucket, never a silent drop.
_DESCRIPTION_CASE_SQL = """CASE
    WHEN lower(evidence) LIKE '%endpoint_type=mcp%'
        THEN 'Censys typed the endpoint endpoint_type=MCP'
    WHEN lower(evidence) LIKE '%response header%'
        THEN 'An MCP-named response header was present, no endpoint located'
    WHEN lower(evidence) LIKE '%cors%' AND lower(evidence) LIKE '%mcp-session-id%'
        THEN 'CORS headers advertise mcp-session-id, no endpoint located'
    WHEN lower(evidence) LIKE '%response body%'
        THEN '"modelcontextprotocol" mentioned in the response body'
    WHEN lower(evidence) LIKE '%banner session-id leak%'
        THEN 'TLS banner leaked a session id'
    WHEN lower(evidence) LIKE '%matched_services%'
        THEN 'Censys matched_services, no header/body evidence returned'
    WHEN lower(evidence) LIKE 'censys web property%'
        THEN 'A Censys web-property aggregate flagged an MCP marker (no per-endpoint detail)'
    WHEN lower(evidence) LIKE 'registry survey:%'
        THEN 'Listed by a third-party registry survey'
    WHEN lower(evidence) = 'mcp registry remote endpoint'
        THEN 'Listed by the official MCP registry'
    WHEN lower(evidence) LIKE 'certificate transparency%'
        THEN 'A certificate-transparency name match'
    ELSE 'Other evidence, no recognised marker pattern'
END"""

_TIER_RANK_CASE_SQL = """CASE
    WHEN lower(evidence) LIKE 'high:%' THEN 3
    WHEN lower(evidence) LIKE 'medium:%' THEN 2
    WHEN lower(evidence) LIKE 'low:%' THEN 1
    ELSE 0
END"""


def evidence_tier_by_target(conn):
    """The "N targets answered HTTP but showed no MCP" card (mockup.html
    #funnel): every NOT_MCP_UNVERIFIED target lands in exactly one row -
    described by what the source actually saw, at its highest evidence
    tier. A target with sources at more than one tier (e.g. a low-tier body
    marker AND a high-tier Censys endpoint type) is counted once, at its
    highest tier - counting per SOURCE instead was the published defect
    (1,770/563/133 = 2,466 against 2,113 rows, an excess of exactly the
    extra source memberships those multi-source targets carry beyond their
    first - not the count of multi-source targets itself, see D102).
    Evidence with no tier prefix at all (the
    censys_web aggregate marker, a registry-survey listing, ...) is its own
    explicit bucket rather than being dropped by a filter that only
    recognised the tiered shape - the published defect this replaces.

    D57: reads `evidence_tier_per_target` (derive.py's materialised
    winning-tier-per-target table, built once at load time) instead of
    re-running the `json_each(sources)` fan-out over all 15,911 targets on
    every render - measured as ~1.5s of the funnel's ~5s total, the reason
    the page drifted back over its 4s budget after D48. The independent
    total this card's partition checks against (`evidence_tier_target_total`
    below) deliberately still reads `inventory` directly, not this table -
    see derive.py's own comment for why."""
    query = """
SELECT description, tier, count(*) AS targets
FROM evidence_tier_per_target
GROUP BY description, tier, tier_rank
ORDER BY tier_rank DESC, targets DESC
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def evidence_tier_per_source_total(conn):
    """The population `evidence_tier_by_target` counts, at the per-SOURCE
    grain instead of per-target (funnel.py's own note: counting per source
    instead of per target gives an excess of exactly the extra source
    memberships multi-source targets carry beyond their first - D102: NOT
    the count of multi-source targets, which is a smaller, separate number).
    Never rendered as the card's own total - only as the contrasting figure
    in that note, computed live so a stale literal
    (1,770/563/133 = 2,466 against 2,113 targets, the published defect this
    guards against) can never drift back onto the page."""
    query = """
SELECT count(*) FROM inventory i, json_each(i.sources) s
WHERE i.mcp_state = 'NOT_MCP_UNVERIFIED'
""".strip()
    return conn.execute(query).fetchone()[0]


EVIDENCE_TIER_TARGET_TOTAL_SQL = "SELECT count(*) FROM inventory WHERE mcp_state = 'NOT_MCP_UNVERIFIED'"


def evidence_tier_target_total(conn):
    """Independent external total for the evidence-tier card's partition
    (D55): a target-grain count of NOT_MCP_UNVERIFIED rows queried directly
    from `inventory`, never summed from `evidence_tier_by_target`'s own
    breakdown rows. Before this, funnel.py computed `expected_total` as
    `sum(row[-1] for row in card.rows)` - the SAME rows the partition check
    then re-sums and compares against itself, so no data shape could ever
    make the check fail (the untiered-bucket defect D26 already published
    once is exactly the kind of silent drop this couldn't have caught)."""
    return conn.execute(EVIDENCE_TIER_TARGET_TOTAL_SQL).fetchone()[0]


def residue_path_count_distribution(conn):
    """D50: how many DISTINCT paths `captures` actually records for the
    winning observation of each 'high' evidence-tier NOT_MCP_UNVERIFIED
    target - funnel.py's residue caveat used to name this as a fixed
    literal ("six paths probed") defended as "a fixed engineering fact
    about the pipeline, never a census measurement that could drift";
    measured over the real cohort only 116 of 135 targets actually had six,
    14 had fewer and 5 had more, and diff.py's own /runs caveat already
    says the prober's lane width CAN change between code commits. This
    query measures it fresh from `captures` every render instead.

    D84: `high_targets` used to be re-derived here via its own
    `inventory i, json_each(i.sources)` fan-out over all NOT_MCP_UNVERIFIED
    targets - a second, near-identical pass over the exact rows
    `evidence_tier_per_target` (derive.py's materialised winning-tier-per-target
    table, built once at load time) already covers, measured at ~0.6s on top
    of `evidence_tier_by_target`'s own ~1.2s read of the same underlying fan-out
    the table replaced. Reading `tier_rank = 3` off that table instead keeps
    this function independently queryable via D05/`sql.py` on its own - one row
    per target_id, joined to `target_path_probe_counts` (inventory.py's own
    materialised per-target distinct-path count, built once at load time)
    by that target's OWN winning (target_id, snapshot) pair from
    `inventory` - never `captures` itself, which D18/D34's guard forbids
    any funnel.py render-path statement from scanning directly."""
    query = """
WITH high_targets AS (
    SELECT target_id FROM evidence_tier_per_target WHERE tier_rank = 3
),
path_counts AS (
    SELECT h.target_id AS target_id,
           coalesce(cpc.paths_probed, 0) AS paths_probed
    FROM high_targets h
    JOIN inventory i ON i.target_id = h.target_id
    LEFT JOIN target_path_probe_counts cpc
        ON cpc.target_id = i.target_id AND cpc.snapshot = i.snapshot
)
SELECT paths_probed, count(*) AS targets
FROM path_counts
GROUP BY paths_probed
ORDER BY paths_probed
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def paas_zone_mcp_present_by_arm(conn):
    """MCP-present NAMES within the seeded PaaS zone watchlist
    (classify.ZONE_WATCHLIST - not the full 37-zone classify.PAAS_ZONES,
    which is what D48 found this query reading before), by arm. D48: two
    fixes over the pre-existing version. (1) `count(DISTINCT host)`, not
    `count(*)`/`sum(CASE...)` - a name probed on more than one port (e.g.
    censys_web's 80+443 pair) was counted once per port, so the progression
    was a target count wearing a "names" label. (2) ordered by each arm's
    OWN first-seen snapshot, never by the metric itself - an `ORDER BY
    mcp_present ASC` guarantees an ascending read regardless of what the
    data says, which makes "the figure climbs" an unfalsifiable claim. The
    caller decides whether the resulting sequence actually climbs.

    D70: this used to read `inventory_derived` - the deduplicated union,
    where "latest observation wins" reassigns a target's row to whichever
    arm probed it LAST, not to every arm that actually observed it. Because
    that tie-break is time-ordered and this progression's own axis is
    time-ordered too, the bias is one-directional: the OLDEST arm loses
    credit for any name a later arm re-probed, no matter what that later
    probe found (ten watchlist names on the real census, all found
    MCP-present by 2026-08-13-shodan-censys, silently reattributed to a
    later arm this way - see analysis_snapshot_d70_arm1/2's fixture
    docstring for a minimal reproduction). The correct source is `state`
    directly - one row per (snapshot, target_id), no cross-snapshot dedup -
    grouped by `arm`, so each arm is credited with exactly what it
    observed. But D18/D34's guard forbids funnel.py's render path from
    touching `state` (or any base table) directly, so this reads
    `derive.py`'s `paas_zone_watchlist_by_arm`, the aggregate itself
    materialised once at load time (the same reasoning
    `evidence_tier_per_target` already applies), never `state`."""
    query = "SELECT arm, probed, mcp_present FROM paas_zone_watchlist_by_arm ORDER BY first_snapshot, arm"
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def paas_zone_watchlist_mcp_present_total(conn):
    """Independent external total for the PaaS-zone watchlist card's
    partition (D48 requirement 5): MCP-present NAMES across the whole
    watchlist, computed as a single aggregate rather than through
    `paas_zone_by_watchlist`'s per-zone breakdown - so a future edit that
    silently drops the watchlist filter from ONE of the two queries (this
    is exactly how D48 happened: the by-arm progression above lost its
    filter while the by-zone table kept its own) makes the partition check
    fail loudly instead of comparing a query against itself."""
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    query = f"""
WITH watchlist(zone) AS (VALUES {watchlist_values})
SELECT count(DISTINCT CASE WHEN mcp_confidence <> 'NONE' THEN host END)
FROM inventory_derived
WHERE paas_zone IN (SELECT zone FROM watchlist)
""".strip()
    return conn.execute(query).fetchone()[0]


def dark_narrow_reason_split(conn):
    """The narrow dark definition's own two reasons, side by side
    (mockup.html #funnel: "NO_DNS 796, DANGLING_CNAME 17") - the split
    `dark_definitions`' combined 'narrow' row sums, so a reader sees which
    reason dominates rather than only the total. Partitions exactly the
    same population `dark_definitions`' narrow row counts (checked by the
    caller against that same total)."""
    query = """
SELECT resolution_status AS reason,
       count(DISTINCT host) AS hostnames,
       count(*) AS probe_targets
FROM inventory
WHERE resolution_status IN ('NO_DNS','DANGLING_CNAME')
GROUP BY resolution_status
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def domain_shape(conn):
    """Domain shape by distinct hostname: IP_LITERAL / DYNAMIC_DNS /
    PAAS_TENANT / PROVIDER_RDNS / CUSTOM_DOMAIN. D44: `domain_class` is now a
    stored column on `inventory_derived` (derive.py's DOMAIN_COLUMNS_SQL,
    still built from classify.py's vendored suffix/zone data via this
    module's own `_domain_class_case_sql` - computed once at load time
    instead of once per render) - reads `inventory_derived` instead of
    re-deriving the CASE over `inventory` per query. Same row set either way:
    `inventory_derived` is a LEFT JOIN onto `inventory` keyed on target_id,
    at most one match, so its row count is exactly `inventory`'s."""
    query = """
SELECT domain_class, count(DISTINCT host) AS hostnames
FROM inventory_derived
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
    seed while the registry arm alone had 344 probed / 210 open there).

    D44: was a LEFT JOIN of the full `inventory_derived` union (65,659 rows)
    against the 22-zone watchlist on a leading-wildcard LIKE, TWICE - 2.89M
    pattern evaluations, 5.55s of an 8.43s warm funnel render, with no index
    able to help a leading '%'. `paas_zone` is now a stored column (same
    "longest zone suffix wins" rule as classify.paas_zone - ZONE_WATCHLIST is
    a subset of classify.PAAS_ZONES, so a watchlist zone that matches is
    always the row's own winning `paas_zone`), so the card is a single GROUP
    BY over `inventory_derived` (one pass, non-NULL `paas_zone` rows only -
    far fewer than the full union) followed by a tiny join against the
    22-row watchlist, instead of the reverse.

    D48: `probed`/`mcp_present`/`open_count` are `count(DISTINCT host)`, not
    `count(*)`/`sum(CASE...)` - a name probed on more than one port (the
    censys_web 80+443 pair) was counted once per port, so e.g.
    azurewebsites.net read "218 probed / 197 present" when the name counts
    are 113 / 102. This table's own zone scope (the watchlist join) was
    already correct; only the row-vs-name grain was wrong.

    D76: `open_count` used to test `mcp_state = 'MCP_OPEN'` directly, a
    narrower population than the SAME word "Open" means on this SAME page's
    Access band and on `/targets?access=OPEN` - both built from derive.py's
    `access='OPEN'` axis, which is MCP_OPEN OR MCP_OPEN_UNCONFIRMED. Six
    watchlist zones disagreed on the real census (koyeb.app read 0 under a
    caveat saying a zero means nobody looked, when the census had in fact
    found an MCP_OPEN_UNCONFIRMED host there). Now reads the stored `access`
    column so this table's "Open" is the identical STATE population as
    everywhere else this page uses the word.

    D96 correction: that fix made the STATE identical, never the GRAIN. This
    query counts `count(DISTINCT host)` over `inventory_derived` (one row per
    probed port) - a host counts as Open if ANY of its ports is access='OPEN'.
    `/targets?access=OPEN` reads `inventory_host_derived`, which rolls each
    host up to its single strongest port (`inventory._STATE_STRENGTH_SQL`,
    ties broken by lowest port number) and shows OPEN only when THAT port is
    OPEN. The two disagree whenever a host's open port is shadowed by an
    equal-or-stronger AUTH_GATED/DISABLED port at a lower port number - two
    real watchlist zones on the census (azurecontainerapps.io, zeabur.app).
    `probed`/`mcp_present` never hit this: the rollup always keeps a host's
    strongest state, and CONFIRMED/PROBABLE/INDICATED-vs-NONE is exactly what
    the strength ranking sorts on, so "any port present" and "strongest port
    present" are the same host set. Only the OPEN-vs-AUTH_GATED-vs-DISABLED
    split inside the single CONFIRMED tier can pick a different port than
    "any port open" would. The funnel's caveat now names this gap explicitly
    rather than claiming the two counts always agree (`funnel._PAAS_ZONE_CAVEAT`)."""
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    query = f"""
WITH watchlist(zone) AS (VALUES {watchlist_values}),
per_zone AS (
    SELECT paas_zone AS zone,
           count(DISTINCT host) AS probed,
           count(DISTINCT CASE WHEN mcp_confidence <> 'NONE' THEN host END) AS mcp_present,
           count(DISTINCT CASE WHEN access = 'OPEN' THEN host END) AS open_count
    FROM inventory_derived
    WHERE paas_zone IS NOT NULL
    GROUP BY paas_zone
),
zone_arms AS (
    SELECT DISTINCT paas_zone AS zone, arm
    FROM inventory_derived
    WHERE paas_zone IS NOT NULL
),
seen AS (
    SELECT zone,
           CASE WHEN count(arm) = 1 THEN max(arm) || ' only' ELSE group_concat(arm, ' + ') END AS seen_by
    FROM zone_arms
    GROUP BY zone
)
SELECT w.zone,
       coalesce(pz.probed, 0) AS probed,
       coalesce(pz.mcp_present, 0) AS mcp_present,
       coalesce(pz.open_count, 0) AS open_count,
       coalesce(seen.seen_by, 'not seeded by any arm') AS seen_by
FROM watchlist w
LEFT JOIN per_zone pz ON pz.zone = w.zone
LEFT JOIN seen ON seen.zone = w.zone
ORDER BY open_count DESC, w.zone
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def _sql_literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def _quote_ident(name):
    return '"' + str(name).replace('"', '""') + '"'


# The part of sources[].source before its first ':' - same rule as
# derive.source_family()/derive._FAMILY_EXPR, duplicated here rather than
# imported: derive.py already does `from . import ... derivations`, so the
# reverse import would be circular.
_SOURCE_FAMILY_SQL = (
    "substr(json_extract(s.value,'$.source'), 1, "
    "instr(json_extract(s.value,'$.source') || ':', ':') - 1)"
)


def paas_zone_source_families(conn):
    """RV19: the distinct source FAMILIES actually present in the loaded
    population, queried - never a hardcoded list - so a fifth source shows
    up in `paas_zone_by_source_family` on its own the moment a run carries
    it, with no code change."""
    query = f"""
SELECT DISTINCT {_SOURCE_FAMILY_SQL} AS family
FROM inventory_derived i, json_each(i.sources) s
ORDER BY family
""".strip()
    return [row[0] for row in conn.execute(query).fetchall()]


def paas_zone_by_source_family(conn, families=None):
    """RV19: the PaaS-zone-watchlist card's arm-labelled breakdown answers
    'which run saw it'; this answers a different question, 'which source
    vouched for it'. Deliberately OVERLAPPING, not a partition: a host
    listed by two sources (1,048 censys+censys_web on the real census) is
    counted under both columns, so the columns never sum to a whole and
    this Card carries no partition. One column per family actually present
    in the loaded population (`families`, from `paas_zone_source_families` -
    a family with zero rows anywhere never gets a permanently-empty
    column); every watchlist zone still gets a row, hit or not, same as
    `paas_zone_by_watchlist`."""
    families = list(paas_zone_source_families(conn)) if families is None else list(families)
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    if not families:
        query = f"""
WITH watchlist(zone) AS (VALUES {watchlist_values})
SELECT w.zone
FROM watchlist w
ORDER BY w.zone
""".strip()
        columns, rows = _run(conn, query)
        return Card(columns, rows, query)
    family_cols_sql = ",\n       ".join(
        f"count(DISTINCT CASE WHEN {_SOURCE_FAMILY_SQL} = {_sql_literal(family)} "
        f"THEN i.host END) AS {_quote_ident(family)}"
        for family in families
    )
    query = f"""
WITH watchlist(zone) AS (VALUES {watchlist_values})
SELECT w.zone,
       {family_cols_sql}
FROM watchlist w
LEFT JOIN inventory_derived i ON i.paas_zone = w.zone
LEFT JOIN json_each(i.sources) s ON 1=1
GROUP BY w.zone
ORDER BY w.zone
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


def paas_zone_source_family_overlap_count(conn):
    """RV19's 'columns overlap and by how much': hosts within the watchlist
    scope carrying MORE THAN ONE source family. Queried independently of
    `paas_zone_by_source_family`'s own columns (summing those would double-
    count exactly the overlap this measures) - same independence rule D55
    already applies to every partition check on this page, even though this
    is not a partition."""
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    query = f"""
WITH watchlist(zone) AS (VALUES {watchlist_values}),
per_host AS (
    SELECT i.host AS host, count(DISTINCT {_SOURCE_FAMILY_SQL}) AS family_count
    FROM inventory_derived i, json_each(i.sources) s
    WHERE i.paas_zone IN (SELECT zone FROM watchlist)
    GROUP BY i.host
)
SELECT count(*) FROM per_host WHERE family_count > 1
""".strip()
    return conn.execute(query).fetchone()[0]


def source_families_by_host(conn, hosts):
    """RV20: the SOURCE SET a takeoverable row's `provenance` field used to
    stand in for, lossily - the same per-family split RV19 already reports
    for the PaaS-zone watchlist, here keyed by an arbitrary set of hosts
    (the watcher's own dark rows) instead of by zone. A host absent from the
    returned dict was never loaded into this census's snapshots at all - the
    caller must render that as "unknown", never as an empty source set."""
    if not hosts:
        return {}
    placeholders = ", ".join("?" for _ in hosts)
    query = f"""
SELECT DISTINCT i.host AS host, {_SOURCE_FAMILY_SQL} AS family
FROM inventory_derived i, json_each(i.sources) s
WHERE i.host IN ({placeholders})
ORDER BY i.host, family
""".strip()
    result = {}
    for host, family in conn.execute(query, list(hosts)).fetchall():
        result.setdefault(host, []).append(family)
    return result


def scanner_ptr_label_candidates(conn, hosts=None):
    """RV22: a candidate signal for "this name reached us only as a
    scanner's reverse-DNS label, never as anything a server operator
    published" - independent of which source collected it (`sources_by_host`
    already answers that question and RV20 retired the field that used to
    conflate the two). `s4_takeover._provenance`'s own SCANNER_PTR_LABEL
    branch requires `kind == 'ip'`, which is unreachable on every frozen
    snapshot measured so far (0 IP-keyed targets carry a non-IP alias) - see
    DASHBOARD.md's RV22 section. This looks for the same fact a different
    way, from evidence a NAME-keyed target already carries on its own seed
    record: Shodan's own `_shodan.ptr` flag (`meta.shodan_ptr`) says that
    record's whole `hostnames` list was reverse-DNS-derived, and the SAME
    record's TLS certificate subject CN is what the server operator actually
    configured it to answer as - independent of the scanner's guess. A host
    is flagged only when its own record has ptr=true, its authority differs
    from that record's cert CN, AND an alias on that SAME record IS the cert
    CN - the record must supply its own more-credible alternative, or this
    stays silent rather than guessing. Deliberately narrow (514 of 67,488
    name-kind targets across the five frozen snapshots, RV22 measurement):
    most rows carry no evidence either way, and a mismatch alone is not
    enough - two real, independently-published names sharing one IP behind a
    load balancer produces the same mismatch shape with none of the ptr
    evidence backing it up."""
    where_hosts = ""
    params = []
    if hosts is not None:
        if not hosts:
            return set()
        where_hosts = f"AND s.authority IN ({', '.join('?' for _ in hosts)})"
        params = list(hosts)
    query = f"""
SELECT DISTINCT s.authority
FROM seed s
WHERE s.kind = 'name'
  AND json_extract(s.meta, '$.shodan_ptr') = 1
  AND json_extract(s.ssl, '$.cert.subject.CN') IS NOT NULL
  AND lower(json_extract(s.ssl, '$.cert.subject.CN')) != lower(s.authority)
  AND EXISTS (
      SELECT 1 FROM json_each(s.aliases) a
      WHERE lower(a.value) = lower(json_extract(s.ssl, '$.cert.subject.CN'))
  )
  {where_hosts}
""".strip()
    return {row[0] for row in conn.execute(query, params).fetchall()}


def _state_meaning_case_sql(state_col):
    """CASE mapping a raw mcp_state to derive.STATE_GLOSS's own text, for
    the drilldown's 4th 'Meaning' column (mockup.html #drill) - a lazy
    import since derive.py itself imports this module at load time (a
    top-level `from . import derive` here would be circular; by the time
    any caller actually calls this function, both modules are fully
    loaded). Anything that isn't a real state (the 'N further states'
    collapsed row) falls to the mockup's own row text for it."""
    from . import derive
    branches = " ".join(
        f"WHEN {state_col} = {_sql_literal(state)} THEN {_sql_literal(meaning)}"
        for state, meaning in derive.STATE_GLOSS.items()
    )
    return f"CASE {branches} ELSE {_sql_literal('expand for the full partition')} END"


def drill_state_distribution(conn, snapshot, top_n=4):
    """The single-run drilldown's state partition (mockup.html #drill): the
    `top_n` largest `mcp_state` values for one run, individually, with
    everything else collapsed into one 'N further states' row so the
    partition stays complete rather than truncating it. Self-contained SQL
    (the snapshot is embedded as a literal, quote-escaped) so D05's
    `sql.run_sql` can reproduce these exact rows with no parameters.

    D57: carries a 4th 'meaning' column (the mockup's own "Meaning" header) -
    it used to be glossed onto the state cell itself by the renderer, which
    concatenated the gloss into the wrong cell instead of the mockup's own
    separate column."""
    lit = _sql_literal(snapshot)
    meaning_case = _state_meaning_case_sql("state")
    query = f"""
WITH counts AS (
    SELECT mcp_state AS state, count(*) AS n
    FROM state WHERE snapshot={lit}
    GROUP BY mcp_state
),
ranked AS (
    SELECT state, n, row_number() OVER (ORDER BY n DESC, state) AS rn
    FROM counts
),
combined AS (
    SELECT state, n AS targets,
           CASE WHEN (SELECT sum(n) FROM counts) = 0 THEN '0.0%'
                ELSE printf('%.1f%%', 100.0 * n / (SELECT sum(n) FROM counts)) END AS pct,
           rn AS sort_key
    FROM ranked WHERE rn <= {top_n}
    UNION ALL
    SELECT count(*) || ' further states', sum(n),
           CASE WHEN (SELECT sum(n) FROM counts) = 0 THEN '0.0%'
                ELSE printf('%.1f%%', 100.0 * sum(n) / (SELECT sum(n) FROM counts)) END,
           {top_n} + 1
    FROM ranked WHERE rn > {top_n}
    HAVING count(*) > 0
)
SELECT state, targets, pct, {meaning_case} AS meaning FROM combined ORDER BY sort_key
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


# Reads `seedless_state` (inventory.py's small materialised anti-join
# against `state`/`seed`, rebuilt once per load) - never `state`/`seed`
# directly, so this stays safe to call from funnel.py's render path, which
# is guarded against base-table scans (D18/D34).
SEEDLESS_STATE_SQL = "SELECT snapshot, target_id FROM seedless_state"

# Trailing path segment of every path the probe ever requests
# (darkhosts/stages/s2_probe.py's PRIMARY_PATHS + LEGACY_PATHS) - used only
# to recognise the SHAPE of the D40 corruption below, never imported from
# darkhosts (this layer has no runtime dependency on the probe).
_PROBED_PATH_WORDS = ("mcp", "api", "messages", "sse", "v1")


def seedless_state_reconciliation(conn):
    """D40: everything both /funnel's header gloss and /runs' overlap card
    need to reconcile the SAME gap without contradicting each other. `state`
    carries every (host,port) a run actually probed; `inventory` (D18's
    seed-JOIN-state union) only ever carries a (host,port) that also has a
    matching `seed` row, so it is always <= state's distinct count, never
    the other way round.

    `total` is the per-observation count (D23's own grain - one per run
    that saw the target); `distinct_count` is the number of distinct
    (host,port) pairs this represents, which is the actual size of the gap
    against `inventory`. `corrupted` are the ones that look like a hostname
    with a probed path word glued onto the end with no separator (e.g.
    "guutit.app" + "mcp" -> "guutit.appmcp") - every one measured on the
    real census resolves NXDOMAIN, consistent with being a bogus string
    rather than a real host. `unexplained` are seed-less but don't match
    that shape - cause not established here, and this layer does not guess
    one (a prior version asserted a redirect mechanism the data does not
    support - see DASHBOARD.md D40)."""
    rows = conn.execute(SEEDLESS_STATE_SQL).fetchall()
    total = len(rows)
    by_snapshot = {}
    hosts_by_target = {}
    for snapshot, target_id in rows:
        by_snapshot[snapshot] = by_snapshot.get(snapshot, 0) + 1
        hosts_by_target[target_id] = target_id.rsplit(":", 1)[0]
    corrupted, unexplained = [], []
    for target_id, host in sorted(hosts_by_target.items()):
        word = next(
            (w for w in _PROBED_PATH_WORDS if host.endswith(w) and "." in host[: -len(w)]),
            None,
        )
        (corrupted if word else unexplained).append(target_id)
    return {
        "total": total,
        "by_snapshot": by_snapshot,
        "distinct_count": len(hosts_by_target),
        "corrupted": corrupted,
        "unexplained": unexplained,
    }


# RV07: the mirror image of SEEDLESS_STATE_SQL - reads `unprobed_seed`
# (inventory.py's materialised seed-LEFT-JOIN-state anti-join), never `seed`/
# `state` directly, for the same reason: this feeds funnel.py's render path,
# which is guarded against scanning `state` directly.
UNPROBED_SEED_SQL = "SELECT count(*) FROM unprobed_seed"


def unprobed_seed_count(conn):
    """D107/RV07: how many `seed` rows have no matching `state` row at all -
    a target this census claimed to have seeded but never actually probed.
    0 on every frozen snapshot today (s3_classify.py writes a `state` row
    for every seed row it processes, however the probe went), which is
    exactly why the PaaS-zone card can name one column "Seeded & probed"
    instead of two - but queried here, never assumed, so a future snapshot
    that breaks the equality is a number that changes on its own."""
    return conn.execute(UNPROBED_SEED_SQL).fetchone()[0]


def seed_row_count(conn):
    """RV07: the raw `seed` row count (D38: 67,817 on the real census) - the
    (snapshot, target_id) grain, which sums to MORE than the deduplicated
    `inventory`/funnel-header `probe_targets` figure (65,659) whenever a
    target is seeded by more than one loaded snapshot. Unlike `state`/
    `captures`/`verdicts`, `seed` carries no join or aggregation cost D18
    needed to hide behind a materialised table - a plain `count(*)` is
    queried directly here, same as several existing render-time callers
    (server.py, runs.py)."""
    return conn.execute("SELECT count(*) FROM seed").fetchone()[0]


def dark_field_disagreement(conn):
    """D22: `resolution_status` and `dark_hosts` (the per-alias
    `host_dark_reason` list s3_classify.py writes) disagree on which names
    are dark. `resolution_status` is the funnel's headline (the conservative
    reading); this reports the contradiction rather than switching to
    `dark_hosts` - a recorded audit recommended that switch and it was
    verified wrong, because some rows are impossible under `dark_hosts`: the
    same record's own `liveness`/`mcp_state` say it completed an HTTP_OK MCP
    handshake while `dark_hosts` claims the host has no DNS record at all. A
    name cannot both resolve for a TLS handshake and have none, so those
    rows are counted separately rather than adjudicated either way.

    Reads only whether a host's OWN entry in its OWN `dark_hosts` array (not
    any alias/CNAME-target entry) carries NO_DNS/DANGLING_CNAME - the same
    two reasons `resolution_status`'s narrow reading uses, so the two counts
    are comparable on the same population of reasons. `json_valid` guards
    every element read: some pre-D22 fixtures store `dark_hosts` as a flat
    list of hostnames rather than `{host, reason}` objects, and that shape
    reads as "no self-entry" here rather than a query error.

    D52: `hostnames` is declared at the HOST grain throughout, but `per_host`
    is one row per (host,port) - `resolution_status`/`host_dark_reason`
    already reduce that correctly (`count(DISTINCT host) WHERE <row
    condition>` is a true per-host "any port" existential). `disagreement`
    did not: it compared the two booleans ROW BY ROW, so a host with one
    port agreeing dark and a second port disagreeing was counted as
    disagreeing even though its own host-grain aggregate (any port dark, on
    either field) agrees on both. `host_agg` reduces each field to one
    boolean per host FIRST, and disagreement compares those - the same grain
    the two totals above it use, so the three counts can be added at all
    (see `tests/fixtures/analysis_snapshot_d52_grain`, where a row-grain
    comparison overcounts disagreement by exactly the one multi-port host).

    D98: the caveat this feeds says "of those [the disagreement set], N are
    impossible", asserting `impossible_handshake_marked_dark` is a SUBSET of
    `disagreement`. It wasn't: this bucket stayed on the raw per-(host,port)
    predicate while `disagreement` moved to the host_agg grain, so a
    multi-port host with one impossible port and a SECOND port agreeing dark
    (host_agg: status_any == field_any == 1, both true) is host-grain
    AGREEING - excluded from `disagreement` - yet still counted here off its
    one impossible row. The `hostnames` cell is filtered to `host IN
    (host_agg WHERE status_any != field_any)` so it can only ever contain
    hosts `disagreement` already contains - a future one-sided grain change
    breaks this containment loudly instead of silently reintroducing the gap
    (see `tests/fixtures/analysis_snapshot_d98_impossible_not_subset`).

    D114: that containment filter must not also apply to `probe_targets` -
    doing so silently dropped the exact record the containment fix was meant
    to surface. `impossible_rows` is the base predicate at the raw
    (host,port) grain, counted twice at two different scopes: `hostnames`
    stays host-grain and contained (D98, unchanged); `probe_targets` is
    EVERY record satisfying the predicate, uncontained, because a record can
    be exactly this impossible on its own port while its host's OTHER port
    agrees dark on both fields - keeping the host out of the (contained)
    hostname count without making the record itself any less impossible.
    The two cells are therefore two different derivations over the same
    predicate, not one number rendered twice, and they can legitimately
    differ (see `tests/fixtures/analysis_snapshot_d98_impossible_not_subset`'s
    shadowed-impossible.example)."""
    query = """
WITH per_host AS (
    SELECT
        host, liveness, mcp_state,
        resolution_status IN ('NO_DNS', 'DANGLING_CNAME') AS by_resolution_status,
        EXISTS (
            SELECT 1 FROM json_each(dark_hosts) je
            WHERE CASE WHEN json_valid(je.value) THEN
                json_extract(je.value, '$.host') = inventory.host
                AND json_extract(je.value, '$.reason') IN ('NO_DNS', 'DANGLING_CNAME')
                ELSE 0 END
        ) AS by_host_dark_reason
    FROM inventory
),
host_agg AS (
    SELECT host, max(by_resolution_status) AS status_any, max(by_host_dark_reason) AS field_any
    FROM per_host GROUP BY host
),
impossible_rows AS (
    SELECT host FROM per_host
    WHERE by_host_dark_reason AND NOT by_resolution_status
      AND liveness = 'HTTP_OK' AND mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED')
)
SELECT 'resolution_status' AS field, count(DISTINCT host) AS hostnames, count(*) AS probe_targets
FROM per_host WHERE by_resolution_status
UNION ALL
SELECT 'host_dark_reason', count(DISTINCT host), count(*)
FROM per_host WHERE by_host_dark_reason
UNION ALL
SELECT 'disagreement', count(*),
    (SELECT count(*) FROM per_host WHERE host IN (SELECT host FROM host_agg WHERE status_any != field_any))
FROM host_agg WHERE status_any != field_any
UNION ALL
SELECT 'impossible_handshake_marked_dark',
    (SELECT count(DISTINCT host) FROM impossible_rows
        WHERE host IN (SELECT host FROM host_agg WHERE status_any != field_any)),
    (SELECT count(*) FROM impossible_rows)
""".strip()
    columns, rows = _run(conn, query)
    return Card(columns, rows, query)


# D41: the funnel's Takeoverable rung's fallback when no watch/<date>.json
# run exists yet - stage 4's own verdict answers "how much of the takeover
# question has RDAP actually run on" without a watcher run at all.
#
# D47 correction: this MUST be counted over `inventory` (the port grain),
# never `inventory_host_derived`. That table keeps ONE row per host, the
# port chosen by mcp_state STRENGTH (inventory.py's _STATE_STRENGTH_SQL) - a
# ranking about which port answered MCP most convincingly, which has
# nothing to do with which port RDAP actually judged. A host whose RDAP
# verdict landed on a port that lost the rollup had that verdict silently
# vanish (worked example: 1.x5s.in - INCONCLUSIVE on :8085, but the rollup
# keeps :80, which carries no verdict at all). Real-census measurement: the
# rollup undercounted coverage by 947 names (1,486 vs the true 2,433).
#
# A name counts as checked if ANY of its ports carries a verdict. When more
# than one port does (rare, but see dual-verdict.example in
# analysis_snapshot_d47_rollup), the most INFORMATIVE status wins -
# REGISTERED/UNREGISTERED are real answers, INCONCLUSIVE is "we don't know"
# and yields to either - rather than whichever port happens to be the
# state-strength representative, which can just as easily carry the less
# informative one.
_RDAP_STRENGTH_SQL = """CASE rdap_status
        WHEN 'REGISTERED' THEN 3
        WHEN 'UNREGISTERED' THEN 2
        WHEN 'INCONCLUSIVE' THEN 1
        ELSE 0
    END"""

RDAP_COVERAGE_FROM_VERDICTS_SQL = f"""
WITH judged AS (
    SELECT host, rdap_status, ROW_NUMBER() OVER (
        PARTITION BY host ORDER BY {_RDAP_STRENGTH_SQL} DESC, port
    ) AS rn
    FROM inventory
    WHERE kind != 'ip' AND rdap_status IS NOT NULL
)
SELECT rdap_status, count(*) FROM judged WHERE rn = 1 GROUP BY rdap_status
""".strip()


def rdap_coverage_from_verdicts(conn):
    """{checked, registered, unregistered, inconclusive} at the NAME grain -
    `checked` counts every name (kind != 'ip') with an rdap_status on AT
    LEAST ONE of its ports, over `inventory` (D47: never
    `inventory_host_derived` - see the module-level comment above
    RDAP_COVERAGE_FROM_VERDICTS_SQL). Reads only the already-materialised
    `inventory` table (D18); computes no verdict and opens no socket."""
    by_status = dict(conn.execute(RDAP_COVERAGE_FROM_VERDICTS_SQL).fetchall())
    registered = by_status.get("REGISTERED", 0)
    unregistered = by_status.get("UNREGISTERED", 0)
    inconclusive = by_status.get("INCONCLUSIVE", 0)
    return {
        "checked": registered + unregistered + inconclusive,
        "registered": registered,
        "unregistered": unregistered,
        "inconclusive": inconclusive,
    }


# D51: the funnel's takeoverable rung, in-snapshot fallback (no watcher run
# to read instead). Same D47 grain rule as RDAP_COVERAGE_FROM_VERDICTS_SQL
# above - counted over `inventory` (the port grain), never
# `inventory_host_derived`'s state-strength rollup, which can silently drop
# the one port a takeover verdict actually landed on. A host counts as
# takeoverable if ANY of its ports was judged so.
TAKEOVERABLE_FROM_VERDICTS_SQL = """
WITH judged AS (
    SELECT host, MAX(verdict_takeoverable) AS any_takeoverable
    FROM inventory
    WHERE kind != 'ip' AND verdict_takeoverable IS NOT NULL
    GROUP BY host
)
SELECT count(*), coalesce(sum(any_takeoverable), 0) FROM judged
""".strip()


def takeoverable_from_verdicts(conn):
    """{judged, takeoverable} at the NAME grain - `judged` counts every name
    (kind != 'ip') stage 4 ever recorded a verdict for, on at least one port;
    `takeoverable` counts those where at least one port's verdict was
    positive. Reads only the already-materialised `inventory` table (D18);
    computes no verdict and opens no socket."""
    judged, takeoverable = conn.execute(TAKEOVERABLE_FROM_VERDICTS_SQL).fetchone()
    return {"judged": judged, "takeoverable": takeoverable}


# D72: the host list behind `takeoverable_from_verdicts`' own `judged` count
# - used by funnel.py to build that rung's own per-run composition (never to
# recompute the judged/takeoverable counts themselves, which stay owned by
# TAKEOVERABLE_FROM_VERDICTS_SQL above).
JUDGED_TAKEOVERABLE_HOSTS_SQL = (
    "SELECT DISTINCT host FROM inventory WHERE kind != 'ip' AND verdict_takeoverable IS NOT NULL"
)


def judged_takeoverable_hosts(conn):
    """Every hostname (kind != 'ip') stage 4 ever recorded a takeover
    verdict for, on at least one port - the same population
    `takeoverable_from_verdicts`' `judged` count sums, as a host list rather
    than a count."""
    return [row[0] for row in conn.execute(JUDGED_TAKEOVERABLE_HOSTS_SQL).fetchall()]


# D51: the takeoverable count's own most severe caveat (D14), derived rather
# than naming a fixed host. The shape: a verdict of takeoverable=1 recorded
# against a resolution_status this census's OWN probe currently calls ALIVE -
# a name judged from a stale/historic dark reading that has since come back,
# so registering it would intercept no client. The real-world example this
# shape was written for is coppertruth.net (judged takeoverable from a PTR-
# label reading, but ALIVE_NOT_MCP in every snapshot since) - nothing here
# names it specifically, so a census carrying no such row renders no caveat.
OVERSTATEMENT_CANDIDATES_SQL = """
SELECT DISTINCT host FROM inventory
WHERE kind != 'ip' AND verdict_takeoverable = 1
  AND resolution_status IN ('ALIVE_MCP', 'ALIVE_NOT_MCP')
ORDER BY host
""".strip()


def overstatement_candidates(conn):
    """Hosts carrying a takeoverable verdict whose CURRENT resolution_status
    (this census's own probe, not the verdict's historic one) is alive -
    see OVERSTATEMENT_CANDIDATES_SQL. Empty on a census with no such row."""
    return [row[0] for row in conn.execute(OVERSTATEMENT_CANDIDATES_SQL).fetchall()]
