"""The union inventory - MATERIALISED TABLES, rebuilt whole on every load.

D03 shipped these as views: a materialised union can go stale against its
inputs, and a view re-derives on every query instead, measured then at
65,675 rows in 0.455s. D18 revisits that decision on a new measurement, not
on taste: at census scale (four real snapshots, 752,454 captures) the same
view cost 94-160s PER REFERENCE, and every card pays it from scratch - GET /
never returned, killed at 9 minutes. Materialising takes 15.4s once, at
load time, and every subsequent query answers in well under a second.

The staleness risk D03 was guarding against is handled a different way here:
`ensure_views(conn)` still rebuilds every table from the current base rows
on every call (load.load_snapshot calls it after every snapshot's insert),
so "materialised" never means "stale" - it means "rebuilt, not re-derived
per query". There is deliberately no incremental rebuild: the dedup is
cross-snapshot (loading snapshot A can change which row wins for a target
snapshot B also saw), so a partial rebuild is not a real option.

Each table is built `CREATE TABLE ... AS SELECT * FROM <view>` off a
throwaway view holding the exact same SQL D03 used - never restated, so the
dedup logic keeps exactly one definition. The throwaway view is dropped
immediately after; nothing outside this module ever queries it, and no
render path may reference it (see test_no_render_path_queries_the_recursive_view).

Three tables plus one cheap view, `ensure_views(conn)` (re)creates all of
them on a writable connection:

- `inventory` (TABLE) - one row per (host, port), the port grain. Dedup by
  ROW_NUMBER() OVER (PARTITION BY host, port ORDER BY probe_at DESC,
  snapshot DESC): the latest observation wins the non-source columns, but
  `sources` is UNIONED across every snapshot that ever saw the (host, port)
  pair, not taken from the winning row alone - a target seeded by both
  shodan and registry keeps both. `snapshots_seen` lists every contributing
  snapshot. IP-literal rows (`kind='ip'`) are kept, not dropped - there is
  no hostname to normalise them to and this layer has no network path for
  reverse DNS.
- `inventory_host` / `inventory_ip_host` (TABLEs) - the host grain, split the
  same way `inventory` itself splits kind='ip' vs not: one row per host,
  taking the strongest mcp_state across that host's ports and a
  `port_count`. This is NOT the mcp_confidence banding (that is D04's
  derived column); it is only an internal ranking used to pick which port's
  row represents the host, and every port's own row is still present,
  unranked, in `inventory`. RV09: the verdict_*/rdap_status/checked_at
  columns are ranked SEPARATELY, by strongest verdict_confidence - a host's
  takeover verdict is never tied to whichever port happened to win the
  mcp_state ranking (`takeover_port` names which port it actually came from).
- `inventory_excluded_ip` (VIEW - a plain filter over the now-fast
  `inventory` table, not worth its own copy) - the IP-literal rows excluded
  from `inventory_host`, each carrying `exclusion_reason` so the exclusion
  is retrievable rather than silent.
- `target_path_probe_counts` (TABLE, D50) - one row per (target_id, snapshot)
  carrying the DISTINCT path count `captures` actually recorded for it, so
  a render-path derivation that needs "how many paths were probed on this
  target" can join this small table instead of scanning `captures` itself.

Nothing here computes a rate - counts only, per CLAUDE.md/DASHBOARD.md.
stdlib sqlite3 only; no network, no file I/O beyond the connection given.
"""

IP_EXCLUSION_REASON = (
    "kind=ip: no hostname to normalise to (zero aliases; this layer has no "
    "network path for reverse DNS)"
)

# mcp_state -> ordinal strength, used only to pick the representative port
# for a host's row in inventory_host. Mirrors the CONFIRMED > PROBABLE >
# INDICATED > NONE ordering DASHBOARD.md documents for mcp_confidence, but
# is not that column - D04 owns the named, reason-coded derivation.
_STATE_STRENGTH_SQL = """CASE mcp_state
        WHEN 'MCP_OPEN' THEN 4
        WHEN 'MCP_AUTH_PROTECTED' THEN 4
        WHEN 'MCP_PRESENT_DISABLED' THEN 4
        WHEN 'MCP_OPEN_UNCONFIRMED' THEN 3
        WHEN 'MCP_ENDPOINT_PROBE_FAILED' THEN 3
        WHEN 'MCP_PRESENT_UNREACHED' THEN 2
        ELSE 1
    END"""

# The recursive dedup, held under a throwaway name - never queried directly
# by any render path (see test_no_render_path_queries_the_recursive_view).
# `ensure_views` builds it, materialises `inventory` from it, then drops it.
_INVENTORY_RECURSIVE_VIEW = "_inventory_recursive_build"

INVENTORY_VIEW_SQL = f"""
CREATE VIEW {_INVENTORY_RECURSIVE_VIEW} AS
WITH probe_time AS (
    SELECT snapshot, target_id, MAX(observed_at) AS probe_at
    FROM captures
    GROUP BY snapshot, target_id
),
base AS (
    SELECT
        s.target_id AS target_id, st.host AS host, s.port AS port,
        s.authority AS authority, s.kind AS kind, s.sources AS sources,
        s.arm AS arm, s.snapshot AS snapshot,
        st.resolution_status AS resolution_status, st.liveness AS liveness,
        st.mcp_state AS mcp_state, st.framework AS framework,
        st.cors_scope AS cors_scope, st.evidence AS evidence,
        st.dark_hosts AS dark_hosts, st.protocol_version AS protocol_version,
        v.rdap_status AS rdap_status,
        v.verdict_takeoverable AS verdict_takeoverable,
        v.verdict_method AS verdict_method,
        v.verdict_platform AS verdict_platform,
        v.verdict_confidence AS verdict_confidence,
        v.verdict_review AS verdict_review,
        v.provenance AS provenance,
        v.checked_at AS checked_at,
        pt.probe_at AS probe_at
    FROM seed s
    JOIN state st ON st.target_id = s.target_id AND st.snapshot = s.snapshot
    LEFT JOIN verdicts v ON v.target_id = s.target_id AND v.snapshot = s.snapshot
    LEFT JOIN probe_time pt ON pt.target_id = s.target_id AND pt.snapshot = s.snapshot
),
ranked AS (
    SELECT *, ROW_NUMBER() OVER (
        PARTITION BY host, port ORDER BY probe_at DESC, snapshot DESC
    ) AS rn
    FROM base
),
sources_agg AS (
    SELECT
        b.host AS host, b.port AS port,
        json_group_array(json(je.value)) AS sources
    FROM base b, json_each(b.sources) je
    GROUP BY b.host, b.port
),
snapshot_list AS (
    -- DISTINCT here, not inside sources_agg's json_each fan-out: a snapshot
    -- whose seed row lists N sources must appear ONCE in snapshots_seen, not
    -- N times (D25 - the previous single CTE emitted the snapshot once per
    -- source, so a target seeded by 9 sources carried its snapshot 9 times).
    SELECT DISTINCT host, port, snapshot FROM base
),
snapshots_agg AS (
    SELECT host, port, json_group_array(snapshot) AS snapshots_seen
    FROM snapshot_list
    GROUP BY host, port
)
SELECT
    r.target_id, r.host, r.port, r.authority, r.kind, r.arm, r.snapshot,
    r.resolution_status, r.liveness, r.mcp_state, r.framework, r.cors_scope,
    r.evidence, r.dark_hosts, r.protocol_version, r.rdap_status, r.verdict_takeoverable,
    r.verdict_method, r.verdict_platform, r.verdict_confidence,
    r.verdict_review, r.provenance, r.checked_at, r.probe_at, sa.sources,
    na.snapshots_seen
FROM ranked r
JOIN sources_agg sa ON sa.host = r.host AND sa.port = r.port
JOIN snapshots_agg na ON na.host = r.host AND na.port = r.port
WHERE r.rn = 1
"""

# RV09: the takeover verdict fields are picked by their OWN ranking, never by
# reusing the state-strength winner above. Before this, a host's verdict_* /
# rdap_status / checked_at columns came from whichever port won
# _STATE_STRENGTH_SQL - a ranking about which port answered MCP most
# convincingly, with no relationship to which port stage 4 actually judged.
# A host live on its strongest-state port but dark-and-judged on a weaker one
# therefore showed that weaker port's real verdict as if it didn't exist (it
# read 'not dark', per targets._TAKEOVER_CASE_SQL's liveness fallback, rather
# than the verdict that was sitting right there). Ranked here by
# _TAKEOVER_STRENGTH_SQL - the strongest verdict_confidence among the host's
# ports, no verdict at all ranking lowest - so any real verdict on any port
# always wins the row over an absent one. Ties (overwhelmingly: no port on
# the host carries a verdict) break the same deterministic way the state
# ranking does, by port ascending.
_TAKEOVER_STRENGTH_SQL = """CASE verdict_confidence
        WHEN 'high' THEN 3
        WHEN 'medium' THEN 2
        WHEN 'low' THEN 1
        ELSE 0
    END"""


# Shared host-grain rollup shape, parameterised only on the kind filter - the
# real-name grain (D03's own inventory_host) and the IP-literal grain (D09's
# inventory_ip_host, needed so the Targets screen can show IP-keyed rows
# host-grain too, per DASHBOARD.md's "kept and flagged, never dropped") are
# otherwise identical: same ranking, same port_count, same column list.
def _host_rollup_sql(view_name, kind_filter):
    return f"""
CREATE VIEW {view_name} AS
WITH ranked AS (
    SELECT *, ROW_NUMBER() OVER (
        PARTITION BY host ORDER BY {_STATE_STRENGTH_SQL} DESC, port
    ) AS host_rn
    FROM inventory
    WHERE {kind_filter}
),
takeover_ranked AS (
    SELECT *, ROW_NUMBER() OVER (
        PARTITION BY host ORDER BY {_TAKEOVER_STRENGTH_SQL} DESC, port
    ) AS takeover_rn
    FROM inventory
    WHERE {kind_filter}
),
counts AS (
    SELECT host, COUNT(*) AS port_count
    FROM inventory
    WHERE {kind_filter}
    GROUP BY host
)
SELECT r.target_id, r.host, r.port, r.authority, r.kind, r.arm, r.snapshot,
       r.resolution_status, r.liveness, r.mcp_state, r.framework,
       r.cors_scope, r.evidence, r.dark_hosts,
       t.rdap_status AS rdap_status,
       t.verdict_takeoverable AS verdict_takeoverable,
       t.verdict_method AS verdict_method, t.verdict_platform AS verdict_platform,
       t.verdict_confidence AS verdict_confidence, t.verdict_review AS verdict_review,
       t.provenance AS provenance, t.checked_at AS checked_at,
       t.port AS takeover_port,
       r.probe_at, r.sources, r.snapshots_seen, c.port_count
FROM ranked r
JOIN counts c ON c.host = r.host
JOIN takeover_ranked t ON t.host = r.host AND t.takeover_rn = 1
WHERE r.host_rn = 1
"""


_INVENTORY_HOST_RECURSIVE_VIEW = "_inventory_host_recursive_build"
_INVENTORY_IP_HOST_RECURSIVE_VIEW = "_inventory_ip_host_recursive_build"

INVENTORY_HOST_VIEW_SQL = _host_rollup_sql(_INVENTORY_HOST_RECURSIVE_VIEW, "kind != 'ip'")
INVENTORY_IP_HOST_VIEW_SQL = _host_rollup_sql(_INVENTORY_IP_HOST_RECURSIVE_VIEW, "kind = 'ip'")

INVENTORY_EXCLUDED_IP_VIEW_SQL = f"""
CREATE VIEW inventory_excluded_ip AS
SELECT *, '{IP_EXCLUSION_REASON}' AS exclusion_reason
FROM inventory
WHERE kind = 'ip'
"""

# D40: `state` rows with no matching `seed` row (D23) - a handful (19 on the
# real census), so unlike the three tables above this needs no throwaway
# view/window function, just a materialised copy of the anti-join. Exists so
# funnel.py's render path (guarded by test_composition_never_reads_state_
# directly / ..._issues_no_base_table_scans against `state` directly) can
# read this gap without a `state` scan at render time - the ONE join against
# `state` happens here, once, at load time.
SEEDLESS_STATE_TABLE_SQL = (
    "CREATE TABLE seedless_state AS "
    "SELECT st.snapshot AS snapshot, st.target_id AS target_id, st.host AS host "
    "FROM state st LEFT JOIN seed s ON s.target_id = st.target_id AND s.snapshot = st.snapshot "
    "WHERE s.target_id IS NULL"
)

# RV07: the mirror-image gap - `seed` rows with no matching `state` row, i.e.
# a target that was seeded but never actually probed. 0 on every frozen
# snapshot today (every seed row gets a state row out of s3_classify), but
# queried rather than assumed, so a future snapshot that breaks that
# equality shows up here instead of being silently assumed away. Same
# materialise-at-load-time reason as `seedless_state`: this JOINs `state`,
# and funnel.py's render path is guarded against scanning `state` directly.
UNPROBED_SEED_TABLE_SQL = (
    "CREATE TABLE unprobed_seed AS "
    "SELECT s.snapshot AS snapshot, s.target_id AS target_id "
    "FROM seed s LEFT JOIN state st ON st.target_id = s.target_id AND st.snapshot = s.snapshot "
    "WHERE st.target_id IS NULL"
)

# D50: how many DISTINCT paths `captures` actually records for each
# (target_id, snapshot) pair - materialised at load time for the same
# reason `seedless_state` is (funnel.py's render path is guarded against
# `FROM captures`/`JOIN captures` appearing in ANY statement it issues -
# D18/D34's own base-table-scan guard - so the one join against `captures`
# this needs happens here, once, never at render time).
TARGET_PATH_PROBE_COUNTS_TABLE_SQL = (
    "CREATE TABLE target_path_probe_counts AS "
    "SELECT target_id, snapshot, count(DISTINCT path) AS paths_probed "
    "FROM captures GROUP BY target_id, snapshot"
)

# The three materialised tables, and the throwaway view each is built from -
# same order both ways (drop derived-on-inventory before inventory itself;
# rebuild inventory first so the other two see its fresh rows).
_TABLES = ("inventory_host", "inventory_ip_host", "inventory")
_ALL_NAMES = (
    "inventory_excluded_ip", "seedless_state", "unprobed_seed", "target_path_probe_counts",
) + _TABLES
_BUILD_VIEWS = (
    _INVENTORY_RECURSIVE_VIEW, _INVENTORY_HOST_RECURSIVE_VIEW, _INVENTORY_IP_HOST_RECURSIVE_VIEW,
)


def _drop_if_exists(conn, name):
    """DROP `name` regardless of whether it is currently a TABLE or a VIEW -
    plain `DROP VIEW IF EXISTS` raises OperationalError ('use DROP TABLE to
    delete table X') when the object exists but is the other kind, which is
    exactly what happens on the second call onward once `ensure_views` has
    turned these into tables (and on a pre-D18 database transitioning from
    views)."""
    row = conn.execute("SELECT type FROM sqlite_master WHERE name=?", (name,)).fetchone()
    if row is not None:
        conn.execute(f"DROP {row[0].upper()} {name}")


def ensure_views(conn):
    """(Re)build the inventory tables (and the one cheap view on top) on
    `conn`, from the base tables' CURRENT rows - every loaded snapshot, not
    just the one just inserted (the dedup is cross-snapshot, so a partial
    rebuild is not a real option; see module docstring). Drops everything
    first, then rebuilds `inventory` before the two rollups that read it, so
    calling this again after a reload never fails on a stale definition and
    never leaves a half-dropped set.
    """
    for name in _ALL_NAMES + _BUILD_VIEWS:
        _drop_if_exists(conn, name)

    conn.execute(INVENTORY_VIEW_SQL)
    conn.execute(f"CREATE TABLE inventory AS SELECT * FROM {_INVENTORY_RECURSIVE_VIEW}")
    conn.execute(f"DROP VIEW {_INVENTORY_RECURSIVE_VIEW}")
    # D57: every evidence-tier query below prunes `inventory` down to its
    # NOT_MCP_UNVERIFIED rows (15,911 of 65,659 on the real census) before
    # doing anything expensive with them - a plain table scan otherwise
    # pays for all 65,659 rows to find that quarter.
    conn.execute("CREATE INDEX idx_inventory_mcp_state ON inventory(mcp_state)")
    # RV30: `derivations.dark_definitions`/`dark_field_disagreement` both
    # `GROUP BY`/filter on `resolution_status` and read `host` - EXPLAIN QUERY
    # PLAN showed a full `SCAN inventory` reading every fat column (`evidence`,
    # `dark_hosts`, `sources`) just to answer a two-column aggregate, measured
    # at ~0.18s on the real census. A covering index turns that into a
    # `SCAN ... USING COVERING INDEX`, measured at ~0.06s.
    conn.execute("CREATE INDEX idx_inventory_resolution_status_host ON inventory(resolution_status, host)")
    # RV30: `derivations.residue_path_count_distribution` JOINs `inventory` on
    # `target_id` for a ~135-row `high_targets` CTE - with no index, SQLite
    # built an AUTOMATIC COVERING INDEX over the full 65,659-row table on
    # every render (its cost scales with the table, not the ~135 probes),
    # measured at ~0.3s. A permanent index removes that per-render rebuild.
    conn.execute("CREATE INDEX idx_inventory_target_id ON inventory(target_id)")

    conn.execute(INVENTORY_HOST_VIEW_SQL)
    conn.execute(f"CREATE TABLE inventory_host AS SELECT * FROM {_INVENTORY_HOST_RECURSIVE_VIEW}")
    conn.execute(f"DROP VIEW {_INVENTORY_HOST_RECURSIVE_VIEW}")

    conn.execute(INVENTORY_IP_HOST_VIEW_SQL)
    conn.execute(f"CREATE TABLE inventory_ip_host AS SELECT * FROM {_INVENTORY_IP_HOST_RECURSIVE_VIEW}")
    conn.execute(f"DROP VIEW {_INVENTORY_IP_HOST_RECURSIVE_VIEW}")

    conn.execute(INVENTORY_EXCLUDED_IP_VIEW_SQL)
    conn.execute(SEEDLESS_STATE_TABLE_SQL)
    conn.execute(UNPROBED_SEED_TABLE_SQL)
    conn.execute(TARGET_PATH_PROBE_COUNTS_TABLE_SQL)
    # RV30: the other half of the automatic-covering-index cost above - the
    # same join's `LEFT JOIN target_path_probe_counts ON (target_id, snapshot)`.
    conn.execute(
        "CREATE INDEX idx_target_path_probe_counts_target_snapshot "
        "ON target_path_probe_counts(target_id, snapshot)"
    )
    assert_snapshots_seen(conn)


def assert_snapshots_seen(conn):
    """Raise loudly, naming the rows, if `snapshots_seen` disagrees with the
    distinct snapshot count for any `inventory` row - the exact fan-out bug
    D25 fixed (a snapshot listed once per contributing source) reintroducing
    itself. Called at the end of `ensure_views`, so a regression fails the
    load rather than shipping a DB the chat can misread. Returns the row
    count on success."""
    rows = conn.execute(
        "SELECT host, port, snapshots_seen, "
        "json_array_length(snapshots_seen) AS n, "
        "(SELECT COUNT(DISTINCT value) FROM json_each(inventory.snapshots_seen)) AS distinct_n "
        "FROM inventory"
    ).fetchall()
    bad = [(host, port, seen, n, distinct_n) for host, port, seen, n, distinct_n in rows if n != distinct_n]
    if bad:
        raise AssertionError(
            f"{len(bad)} inventory row(s) have snapshots_seen longer than the distinct "
            f"snapshot count (fan-out bug): {bad[:5]}"
        )
    return len(rows)
