"""D04: mcp_confidence / access - two independent axes over mcp_state - plus
last_seen_live / last_seen_source / last_seen_live_reason. Layered on top of
D03's `inventory` table as `inventory_derived`. Shipped as a view originally
(the same staleness argument inventory.py's module docstring made); D18
materialises this the same way and for the same reason - see that docstring
for the measurement.

mcp_confidence and access are TWO AXES, not one ladder (DASHBOARD.md):
MCP_AUTH_PROTECTED is *stronger evidence* than MCP_OPEN_UNCONFIRMED (both are
in the confidence axis), while MCP_OPEN versus MCP_AUTH_PROTECTED is not a
confidence difference at all - one is reachable, one is gated (that's the
access axis). Collapsing them onto one ladder is the mixed-metric error this
project has already published a correction for. `access` is therefore NULL
for any row whose mcp_confidence is NONE - it never nests inside confidence.

Every mcp_state not explicitly listed below still lands in mcp_confidence=
NONE (never raises on load), but `assert_partitions` distinguishes "known to
be non-MCP" (KNOWN_NONE_STATES, the rest of T12's 11-state taxonomy) from
truly unmapped (a typo or a new state nobody wired into either axis) and
raises loudly, naming the value, for the latter - so an unrecognised state
never gets silently absorbed as if it were a validated negative.

last_seen_live branches on LIVENESS, never mcp_state - a host that answered
HTTP but was not MCP is still live. When liveness != HTTP_OK, or no capture
was ever recorded for the winning row, the seed's own per-source observed_at
values are considered: the maximum non-null one wins (last_seen_source=SEED).
When every source lacks a timestamp, last_seen_live stays NULL and a reason
code is set from the source family - SOURCE_HAS_NO_TIMESTAMP for censys_web
(null by construction: a web-property aggregate bucket carries no scan
timestamp) or SOURCE_IS_A_LISTING for the registry (a listing is a
publication, not a sighting). The snapshot freeze date is never substituted -
there is no seed query time anywhere.

Raw sources disagree on shape: `captures.observed_at` carries microseconds
and a `+00:00` offset, `seed.sources[].observed_at` is either a bare `Z`
suffix or (registry entries) no offset at all. Compared as raw strings these
three shapes do not sort chronologically against each other or against a
cutoff built from a `datetime` (D30) - a same-instant naive value, being a
strict prefix of its offset-aware twin, sorts as strictly earlier. `strftime`
normalises every shape to one canonical `YYYY-MM-DDTHH:MM:SS+00:00` (no
microseconds, one offset spelling, treating every source as already UTC -
consistent with there being no timezone field anywhere in this pipeline)
before it is ever stored as `last_seen_live`, so every consumer - the range
filter's `>=` comparison and the rendered cell alike - compares and displays
that one representation, never the raw column.

stdlib sqlite3 only, no file I/O, no network - this module only ever touches
the connection it is given.
"""
from . import classify, derivations, inventory

# --- axis 1: mcp_confidence -------------------------------------------------
CONFIRMED_STATES = {"MCP_OPEN", "MCP_AUTH_PROTECTED", "MCP_PRESENT_DISABLED"}
PROBABLE_STATES = {"MCP_OPEN_UNCONFIRMED", "MCP_ENDPOINT_PROBE_FAILED"}
INDICATED_STATES = {"MCP_PRESENT_UNREACHED"}
# The rest of T12's 11-state taxonomy that is legitimately non-MCP (NONE) -
# kept apart from "unmapped" so a state outside this whole set is reported
# rather than silently absorbed. See assert_partitions.
KNOWN_NONE_STATES = {
    "NOT_MCP_UNVERIFIED", "INDETERMINATE_REDIRECT", "INDETERMINATE_WAF",
    "INDETERMINATE_TLS", "UNREACHABLE",
}
KNOWN_MCP_STATES = CONFIRMED_STATES | PROBABLE_STATES | INDICATED_STATES | KNOWN_NONE_STATES

# --- axis 2: access (MCP-positive rows only; NULL elsewhere) ---------------
OPEN_STATES = {"MCP_OPEN", "MCP_OPEN_UNCONFIRMED"}
AUTH_GATED_STATES = {"MCP_AUTH_PROTECTED"}
DISABLED_STATES = {"MCP_PRESENT_DISABLED"}
UNREACHED_STATES = {"MCP_ENDPOINT_PROBE_FAILED", "MCP_PRESENT_UNREACHED"}

# Source family (the part of sources[].source before the first ':') -> the
# reason code recorded when that family is the only evidence and it carries
# no observed_at. Not every family needing a reason is here yet - a family
# absent from this map simply leaves last_seen_live_reason NULL, which is
# correct today (no third no-timestamp family is known) and reportable if one
# ever appears.
REASON_BY_FAMILY = {
    "censys_web": "SOURCE_HAS_NO_TIMESTAMP",
    "registry": "SOURCE_IS_A_LISTING",
}


class UnmappedStateError(Exception):
    """An mcp_state value outside T12's known 11-state taxonomy reached the
    confidence/access derivation - reported loudly rather than silently
    absorbed into NONE."""


def mcp_confidence(mcp_state):
    if mcp_state in CONFIRMED_STATES:
        return "CONFIRMED"
    if mcp_state in PROBABLE_STATES:
        return "PROBABLE"
    if mcp_state in INDICATED_STATES:
        return "INDICATED"
    return "NONE"


def access(mcp_state):
    if mcp_state in OPEN_STATES:
        return "OPEN"
    if mcp_state in AUTH_GATED_STATES:
        return "AUTH_GATED"
    if mcp_state in DISABLED_STATES:
        return "DISABLED"
    if mcp_state in UNREACHED_STATES:
        return "UNREACHED"
    return None


# D36: human labels/glosses for the two axes' bare enum values, kept beside
# the axis definitions above rather than re-derived per renderer - funnel.py's
# stage bands, runs.py's per-run mini-bands and targets.py's table cells all
# render one of these four confidence/access values and none of them may
# stay a bare uppercase token (DASHBOARD.md's card-style rule: "enum values
# get a human gloss on first use").
CONFIDENCE_LABELS = {"CONFIRMED": "Confirmed", "PROBABLE": "Probable", "INDICATED": "Indicated", "NONE": "None"}
ACCESS_LABELS = {"OPEN": "Open", "AUTH_GATED": "Auth gated", "UNREACHED": "Unreached", "DISABLED": "Disabled"}

CONFIDENCE_GLOSS = {
    "CONFIRMED": "protocol-level proof — a handshake, or an RFC 9728 challenge on a located endpoint",
    "PROBABLE": "a signal seen, no completed proof",
    "INDICATED": "seed evidence only — the probe never reached it",
    "NONE": "no MCP evidence at all",
}
ACCESS_GLOSS = {
    "OPEN": "reachable, no auth required",
    "AUTH_GATED": "confirmed MCP, behind auth",
    "UNREACHED": "evidence of MCP, endpoint never reached",
    "DISABLED": "present but disabled by the operator",
}

# D42: the pill severity variant for each enum value ("" = plain/green, the
# best case; "g" = amber; "m" = grey/muted; "r" = red - reserved for an
# actionable danger elsewhere, e.g. targets.py's takeoverable cell, never
# used on this axis). Mirrors the mockup's own targets-table rows: CONFIRMED
# and OPEN render bare, NONE and UNREACHED render "m".
CONFIDENCE_PILL = {"CONFIRMED": "", "PROBABLE": "g", "INDICATED": "m", "NONE": "m"}
ACCESS_PILL = {"OPEN": "", "AUTH_GATED": "g", "UNREACHED": "m", "DISABLED": "m"}

# T12's 11-state taxonomy, glossed once here rather than per module -
# `_STATE_GLOSS` used to live in runs.py alone; targets.py's port-expand rows
# render a bare mcp_state too (e.g. MCP_PRESENT_DISABLED) and need the same
# meaning attached on first use.
STATE_GLOSS = {
    "MCP_OPEN": "handshake completed — callable with no auth",
    "MCP_OPEN_UNCONFIRMED": "mcp-session-id on a 2xx, no handshake",
    "MCP_AUTH_PROTECTED": "confirmed MCP, behind auth",
    "MCP_PRESENT_DISABLED": "MCP present but disabled by the operator",
    "MCP_ENDPOINT_PROBE_FAILED": "endpoint located, probe could not complete",
    "MCP_PRESENT_UNREACHED": "seed evidence of MCP, probe never reached it",
    "NOT_MCP_UNVERIFIED": "answered, no MCP evidence",
    "INDETERMINATE_REDIRECT": "redirected off-scope, could not follow",
    "INDETERMINATE_WAF": "blocked by a WAF/bot check",
    "INDETERMINATE_TLS": "TLS handshake failed",
    "UNREACHABLE": "no connection at any layer",
}

# D62: resolution_status is the OTHER bare enum in targets.py's port-expand
# sub-rows (mcp_state gets STATE_GLOSS above; resolution_status got nothing).
# The two dark reasons read the same at a glance - "gone" - so the gloss
# spells out the actionable difference: NO_DNS/DANGLING_CNAME are the name
# itself going away (acquirable), DEAD_A_RECORD is the name still owned but
# the service behind it down (not a takeover target at all).
RESOLUTION_STATUS_GLOSS = {
    "NO_DNS": "no DNS record at all — the name is free to register",
    "DANGLING_CNAME": "CNAME points at an unclaimed provider slot — acquirable there",
    "DEAD_A_RECORD": "name still resolves, nothing answers — registered, not a takeover target",
    "ALIVE_MCP": "resolves and served MCP as of the last probe",
    "ALIVE_NOT_MCP": "resolves and answered HTTP, but not MCP",
    # RV08: the sixth resolution_status value (352 rows on the real census) -
    # s3_classify.py's own fallback when every DNS query for the host came
    # back SERVFAIL/timeout rather than a definitive NXDOMAIN/OK, so neither
    # "alive" nor "dark" could be established at all.
    "INCONCLUSIVE": "DNS lookups failed transiently (SERVFAIL/timeout) — neither alive nor dark could be confirmed",
}


def source_family(source):
    return (source or "").split(":", 1)[0]


def last_seen(liveness, sources, probe_at):
    """(last_seen_live, last_seen_source, last_seen_live_reason) for one
    target. `sources` is the row's own seed provenance list (dicts with
    `source`/`observed_at`); `probe_at` is MAX(captures.observed_at) for that
    target, or None if no capture was ever recorded."""
    if liveness == "HTTP_OK" and probe_at:
        return probe_at, "PROBE", None
    dated = [s.get("observed_at") for s in (sources or []) if s.get("observed_at")]
    if dated:
        return max(dated), "SEED", None
    families = sorted({source_family(s.get("source")) for s in (sources or [])})
    reason = next((REASON_BY_FAMILY[f] for f in families if f in REASON_BY_FAMILY), None)
    return None, None, reason


def _in_list_sql(column, values):
    quoted = ", ".join(f"'{v}'" for v in sorted(values))
    return f"{column} IN ({quoted})"


def _confidence_case_sql(column):
    return (
        f"CASE WHEN {_in_list_sql(column, CONFIRMED_STATES)} THEN 'CONFIRMED' "
        f"WHEN {_in_list_sql(column, PROBABLE_STATES)} THEN 'PROBABLE' "
        f"WHEN {_in_list_sql(column, INDICATED_STATES)} THEN 'INDICATED' "
        f"ELSE 'NONE' END"
    )


def _access_case_sql(column):
    return (
        f"CASE WHEN {_in_list_sql(column, OPEN_STATES)} THEN 'OPEN' "
        f"WHEN {_in_list_sql(column, AUTH_GATED_STATES)} THEN 'AUTH_GATED' "
        f"WHEN {_in_list_sql(column, DISABLED_STATES)} THEN 'DISABLED' "
        f"WHEN {_in_list_sql(column, UNREACHED_STATES)} THEN 'UNREACHED' "
        f"ELSE NULL END"
    )


# The part of sources[].source before its first ':', mirrored from
# source_family() above - kept as SQL text since json_each rows never leave
# the database, and re-deriving it in Python per row would need a second
# fetch. `source || ':'` guarantees instr() always finds a colon, matching
# str.split(':', 1)[0] whether or not the value has one.
_FAMILY_EXPR = (
    "substr(json_extract(s.value,'$.source'), 1, "
    "instr(json_extract(s.value,'$.source') || ':', ':') - 1)"
)


def _reason_case_sql(family_expr):
    branches = " ".join(
        f"WHEN {family_expr} = '{family}' THEN '{reason}'"
        for family, reason in REASON_BY_FAMILY.items()
    )
    return f"CASE {branches} END"


# One canonical shape for every last_seen_live source shape - see the module
# docstring's "Raw sources disagree on shape" paragraph. Applied at the point
# a value becomes last_seen_live, so the column is normalised whether it read
# a NULL-passthrough (strftime returns NULL for a NULL input, so the
# surrounding CASE's NULL branches are unaffected).
def _normalise_ts_sql(expr):
    return f"strftime('%Y-%m-%dT%H:%M:%S+00:00', {expr})"


# D44: paas_zone (and domain_class, which targets.py used to re-derive with
# its own inline CASE per query) materialised here too - the same case-SQL
# helper derivations.py already defines, computed once at load time instead
# of once per render. Kept as a string appended to `_derived_view_sql`'s
# SELECT list (rather than hardcoded into it) so the mini, columns-only base
# table `tests/test_analysis_derive.py` drives directly - which carries no
# `authority`/`kind` column at all - is untouched.
DOMAIN_COLUMNS_SQL = (
    f", {derivations.domain_class_case_sql('i.authority', 'i.kind')} AS domain_class"
    f", {derivations.paas_zone_case_sql('i.authority')} AS paas_zone"
)


def _derived_view_sql(view_name, base_view, extra_columns_sql=""):
    """Same shape for any host- or port-grain base view: D09's targets table
    needs the mcp_confidence/access/last_seen_* columns at the host grain too
    (both the real-name grain and the IP-literal grain, so IP-keyed rows can
    still be shown - see inventory.inventory_ip_host), not just D03's
    port-grain `inventory`. `extra_columns_sql`, if given, is spliced
    straight into the final SELECT list (see DOMAIN_COLUMNS_SQL above) -
    empty by default so a caller with no `authority`/`kind` column (the mini
    base table in tests/test_analysis_derive.py) is unaffected."""
    return f"""
CREATE VIEW {view_name} AS
WITH seed_seen AS (
    SELECT i.target_id,
           MAX(json_extract(s.value,'$.observed_at')) AS max_seed_date
    FROM {base_view} i, json_each(i.sources) s
    WHERE json_extract(s.value,'$.observed_at') IS NOT NULL
    GROUP BY i.target_id
),
seed_reason AS (
    SELECT i.target_id,
           MIN({_reason_case_sql(_FAMILY_EXPR)}) AS reason
    FROM {base_view} i, json_each(i.sources) s
    GROUP BY i.target_id
)
SELECT
    i.*,
    {_confidence_case_sql('i.mcp_state')} AS mcp_confidence,
    {_access_case_sql('i.mcp_state')} AS access,
    CASE
        WHEN i.liveness = 'HTTP_OK' AND i.probe_at IS NOT NULL THEN {_normalise_ts_sql('i.probe_at')}
        WHEN ss.max_seed_date IS NOT NULL THEN {_normalise_ts_sql('ss.max_seed_date')}
        ELSE NULL
    END AS last_seen_live,
    CASE
        WHEN i.liveness = 'HTTP_OK' AND i.probe_at IS NOT NULL THEN 'PROBE'
        WHEN ss.max_seed_date IS NOT NULL THEN 'SEED'
        ELSE NULL
    END AS last_seen_source,
    CASE
        WHEN i.liveness = 'HTTP_OK' AND i.probe_at IS NOT NULL THEN NULL
        WHEN ss.max_seed_date IS NOT NULL THEN NULL
        ELSE sr.reason
    END AS last_seen_live_reason
    {extra_columns_sql}
FROM {base_view} i
LEFT JOIN seed_seen ss ON ss.target_id = i.target_id
LEFT JOIN seed_reason sr ON sr.target_id = i.target_id
"""


# D18: these are read on the funnel/targets hot path (funnel.py's
# confidence_bands/access_bands, targets.py's filters) exactly like
# inventory.py's own tables, and pay the same recursive-view cost per
# reference at census scale - materialised the same way, off a throwaway
# view holding the same SQL, never restated.
_INVENTORY_DERIVED_BUILD = "_inventory_derived_recursive_build"
_INVENTORY_HOST_DERIVED_BUILD = "_inventory_host_derived_recursive_build"
_INVENTORY_IP_HOST_DERIVED_BUILD = "_inventory_ip_host_derived_recursive_build"

INVENTORY_DERIVED_VIEW_SQL = _derived_view_sql(_INVENTORY_DERIVED_BUILD, "inventory", DOMAIN_COLUMNS_SQL)
INVENTORY_HOST_DERIVED_VIEW_SQL = _derived_view_sql(
    _INVENTORY_HOST_DERIVED_BUILD, "inventory_host", DOMAIN_COLUMNS_SQL
)
INVENTORY_IP_HOST_DERIVED_VIEW_SQL = _derived_view_sql(
    _INVENTORY_IP_HOST_DERIVED_BUILD, "inventory_ip_host", DOMAIN_COLUMNS_SQL
)

# (table name, build view name, its CREATE VIEW sql) - rebuilt in this order
# every call, same idempotency guarantee as inventory.ensure_views.
_DERIVED = (
    ("inventory_derived", _INVENTORY_DERIVED_BUILD, INVENTORY_DERIVED_VIEW_SQL),
    ("inventory_host_derived", _INVENTORY_HOST_DERIVED_BUILD, INVENTORY_HOST_DERIVED_VIEW_SQL),
    ("inventory_ip_host_derived", _INVENTORY_IP_HOST_DERIVED_BUILD, INVENTORY_IP_HOST_DERIVED_VIEW_SQL),
)

# D57: `evidence_tier_by_target`/`residue_path_count_distribution` each ran
# their own `inventory i, json_each(i.sources)` fan-out over all 15,911
# NOT_MCP_UNVERIFIED targets on EVERY funnel render - measured as the single
# largest cost on the page (~1.5s + ~0.6s of a ~5s render on the real
# census), the reason the funnel drifted back over its 4s budget after D48.
# Materialised once here, at load time, the same reasoning D50's
# `target_path_probe_counts` already applies to `captures`. Deliberately
# NOT read by `derivations.EVIDENCE_TIER_TARGET_TOTAL_SQL` or
# `evidence_tier_per_source_total` - both stay reading `inventory` directly,
# so D55's independence guarantee (the partition check must never compare a
# query against a table built from its own rows) still holds: if this table
# ever silently dropped a target, the partition would raise instead of
# rendering a page that looks internally consistent.
EVIDENCE_TIER_PER_TARGET_TABLE_SQL = f"""
CREATE TABLE evidence_tier_per_target AS
WITH raw_evidence AS (
    SELECT i.target_id AS target_id,
           json_extract(s.value,'$.evidence') AS evidence
    FROM inventory i, json_each(i.sources) s
    WHERE i.mcp_state = 'NOT_MCP_UNVERIFIED'
),
classified AS (
    SELECT target_id, evidence, {derivations._TIER_RANK_CASE_SQL} AS tier_rank
    FROM raw_evidence
),
winning_tier AS (
    SELECT target_id, max(tier_rank) AS tier_rank FROM classified GROUP BY target_id
),
described AS (
    SELECT c.target_id AS target_id, c.tier_rank AS tier_rank,
           {derivations._DESCRIPTION_CASE_SQL.replace('(evidence)', '(c.evidence)')} AS description,
           row_number() OVER (
               PARTITION BY c.target_id
               ORDER BY {derivations._DESCRIPTION_CASE_SQL.replace('(evidence)', '(c.evidence)')}
           ) AS rn
    FROM classified c
    JOIN winning_tier w ON w.target_id = c.target_id AND c.tier_rank = w.tier_rank
)
SELECT target_id, tier_rank,
       CASE tier_rank WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE 'untiered' END AS tier,
       description
FROM described WHERE rn = 1
"""


# D70: the funnel's PaaS-zone-watchlist-by-arm progression used to read
# `inventory_derived` - the deduplicated union, where "latest observation
# wins" reassigns a target's row to whichever arm probed it LAST. Because
# that tie-break is time-ordered and the progression's own axis is
# time-ordered too, the bias is one-directional: the oldest arm silently
# loses credit for any watchlist name a later arm re-probed, regardless of
# what the later probe found (ten names on the real census, all genuinely
# found MCP-present by the oldest arm, reattributed this way). The correct
# source is `state` directly - one row per (snapshot, target_id), no
# cross-snapshot dedup - grouped by `arm`, so each arm is credited with
# exactly what it observed. But D18/D34's own guard forbids funnel.py's
# render path from touching `state` (or any base table) directly, so - the
# same reasoning `EVIDENCE_TIER_PER_TARGET_TABLE_SQL` above already applies
# - the AGGREGATE itself is materialised once here, at load time, and
# `derivations.paas_zone_mcp_present_by_arm` only ever reads this table.
_PAAS_ZONE_MCP_PRESENT_STATES = CONFIRMED_STATES | PROBABLE_STATES | INDICATED_STATES


def _paas_zone_watchlist_by_arm_table_sql():
    states_sql = ", ".join(f"'{s}'" for s in sorted(_PAAS_ZONE_MCP_PRESENT_STATES))
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    zone_case = derivations.paas_zone_case_sql("host")
    return f"""
CREATE TABLE paas_zone_watchlist_by_arm AS
WITH watchlist(zone) AS (VALUES {watchlist_values})
SELECT arm,
       count(DISTINCT host) AS probed,
       count(DISTINCT CASE WHEN mcp_state IN ({states_sql}) THEN host END) AS mcp_present,
       min(snapshot) AS first_snapshot
FROM state
WHERE ({zone_case}) IN (SELECT zone FROM watchlist)
GROUP BY arm
""".strip()


PAAS_ZONE_WATCHLIST_BY_ARM_TABLE_SQL = _paas_zone_watchlist_by_arm_table_sql()


def ensure_view(conn):
    """(Re)build every `*_derived` TABLE on `conn` from the base inventory
    tables' current rows. Safe to call again after a reload - drops
    everything first, whether it currently exists as a TABLE or a VIEW (a
    pre-D18 database had these as views), same pattern as
    inventory.ensure_views, which this must run after (each `_derived` table
    reads the already-materialised `inventory`/`inventory_host`/
    `inventory_ip_host` table)."""
    for name, build_name, _ in _DERIVED:
        inventory._drop_if_exists(conn, name)
        inventory._drop_if_exists(conn, build_name)
    inventory._drop_if_exists(conn, "evidence_tier_per_target")
    inventory._drop_if_exists(conn, "paas_zone_watchlist_by_arm")
    for name, build_name, build_sql in _DERIVED:
        conn.execute(build_sql)
        conn.execute(f"CREATE TABLE {name} AS SELECT * FROM {build_name}")
        conn.execute(f"DROP VIEW {build_name}")
    # RV01: targets.port_rows does `WHERE host = ?` against inventory_derived
    # (1.3GB on the real census) with no index - measured at 2.0-2.6s for a
    # host's first expand, a full SCAN every time. Rebuilt here every call
    # since the table itself is dropped and recreated above.
    conn.execute("CREATE INDEX idx_inventory_derived_host ON inventory_derived (host)")
    # RV30: every PaaS-zone-watchlist query (`derivations.paas_zone_by_watchlist`,
    # `paas_zone_by_source_family`, `paas_zone_source_family_overlap_count`) LEFT
    # JOINs the ~24-zone watchlist against this table `ON i.paas_zone = w.zone`
    # with no index - EXPLAIN QUERY PLAN showed `SCAN i LEFT-JOIN` (a full
    # 65,659-row scan per watchlist zone) on the real census, measured at 1.6s
    # for `paas_zone_by_watchlist` alone. With this index the same plan reads
    # `SEARCH i USING INDEX ... (paas_zone=?)` and the query drops to ~0.02s.
    conn.execute("CREATE INDEX idx_inventory_derived_paas_zone ON inventory_derived (paas_zone)")
    # RV30: the funnel's header/composition/confidence-band queries are all
    # `GROUP BY`s over a handful of short enum columns (`mcp_confidence`,
    # `access`, `arm`, `snapshot`, `mcp_state`, `resolution_status`) plus
    # `count(DISTINCT host)` - each one, unindexed, was a full `SCAN
    # inventory_derived` that pays to read every row's fat columns (`evidence`,
    # `sources`, `dark_hosts`, `checked_at`) it never needed. EXPLAIN QUERY
    # PLAN confirmed a single covering index over just these columns turns
    # every one of them into `SCAN ... USING COVERING INDEX`, regardless of
    # which subset/order a given query groups by - measured on the real
    # census at ~0.1-0.16s per query before, ~0.01-0.09s after.
    conn.execute(
        "CREATE INDEX idx_inventory_derived_funnel_cols ON inventory_derived "
        "(mcp_confidence, access, arm, snapshot, mcp_state, resolution_status, host)"
    )
    conn.execute(EVIDENCE_TIER_PER_TARGET_TABLE_SQL)
    conn.execute(
        "CREATE INDEX idx_evidence_tier_per_target_tier_rank ON evidence_tier_per_target(tier_rank)"
    )
    conn.execute(PAAS_ZONE_WATCHLIST_BY_ARM_TABLE_SQL)


def assert_partitions(conn):
    """Raise loudly, naming the gap, if mcp_confidence/access fail to
    partition `inventory_derived` - including an mcp_state value outside
    T12's known taxonomy, which the SQL CASE would otherwise fold silently
    into NONE. Returns the bucket counts for both axes on success."""
    rows = conn.execute("SELECT mcp_state, mcp_confidence, access FROM inventory_derived").fetchall()
    total = len(rows)

    unmapped = sorted({r[0] for r in rows if r[0] not in KNOWN_MCP_STATES})
    if unmapped:
        raise UnmappedStateError(
            f"mcp_state value(s) outside the known T12 taxonomy reached "
            f"inventory_derived and were folded into NONE: {unmapped}"
        )

    confidence_counts = {}
    for _, conf, _ in rows:
        confidence_counts[conf] = confidence_counts.get(conf, 0) + 1
    confidence_total = sum(confidence_counts.values())
    if confidence_total != total:
        raise AssertionError(
            f"mcp_confidence buckets sum to {confidence_total}, not the row count {total}: "
            f"{confidence_counts}"
        )

    valid_access = {"OPEN", "AUTH_GATED", "DISABLED", "UNREACHED"}
    mcp_positive = [(conf, acc) for _, conf, acc in rows if conf != "NONE"]
    access_counts = {}
    for conf, acc in mcp_positive:
        if acc not in valid_access:
            raise AssertionError(f"MCP-positive row with confidence={conf} has unmapped access={acc!r}")
        access_counts[acc] = access_counts.get(acc, 0) + 1
    access_total = sum(access_counts.values())
    if access_total != len(mcp_positive):
        raise AssertionError(
            f"access buckets sum to {access_total}, not the MCP-positive row count "
            f"{len(mcp_positive)}: {access_counts}"
        )

    leaked = [acc for _, conf, acc in rows if conf == "NONE" and acc is not None]
    if leaked:
        raise AssertionError(f"{len(leaked)} non-MCP row(s) carry a non-NULL access value: {leaked}")

    return {"mcp_confidence": confidence_counts, "access": access_counts}
