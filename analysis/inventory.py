"""The union inventory - as VIEWS, never a materialised table.

A materialised union can go stale against its inputs, which is the failure
mode this project keeps publishing corrections for (DASHBOARD.md's defect
table); a view re-derives on every query instead, at a measured cost
(65,675 rows in 0.455s on the real census) far below what would justify a
build step.

Three views, `ensure_views(conn)` (re)creates all of them on a writable
connection:

- `inventory` - one row per (host, port), the port grain. Dedup by
  ROW_NUMBER() OVER (PARTITION BY host, port ORDER BY probe_at DESC,
  snapshot DESC): the latest observation wins the non-source columns, but
  `sources` is UNIONED across every snapshot that ever saw the (host, port)
  pair, not taken from the winning row alone - a target seeded by both
  shodan and registry keeps both. `snapshots_seen` lists every contributing
  snapshot. IP-literal rows (`kind='ip'`) are kept, not dropped - there is
  no hostname to normalise them to and this layer has no network path for
  reverse DNS.
- `inventory_host` - the host grain: one row per host (IP-literal rows
  excluded - see `inventory_excluded_ip`), taking the strongest mcp_state
  across that host's ports and a `port_count`. This is NOT the mcp_confidence
  banding (that is D04's derived column); it is only an internal ranking
  used to pick which port's row represents the host, and every port's own
  row is still present, unranked, in `inventory`.
- `inventory_excluded_ip` - the IP-literal rows dropped from
  `inventory_host`, each carrying `exclusion_reason` so the exclusion is
  retrievable rather than silent.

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

INVENTORY_VIEW_SQL = """
CREATE VIEW inventory AS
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
        st.dark_hosts AS dark_hosts,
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
unioned AS (
    SELECT
        b.host AS host, b.port AS port,
        json_group_array(json(je.value)) AS sources,
        json_group_array(b.snapshot) AS snapshots_seen
    FROM base b, json_each(b.sources) je
    GROUP BY b.host, b.port
)
SELECT
    r.target_id, r.host, r.port, r.authority, r.kind, r.arm, r.snapshot,
    r.resolution_status, r.liveness, r.mcp_state, r.framework, r.cors_scope,
    r.evidence, r.dark_hosts, r.rdap_status, r.verdict_takeoverable,
    r.verdict_method, r.verdict_platform, r.verdict_confidence,
    r.verdict_review, r.provenance, r.checked_at, r.probe_at, u.sources,
    u.snapshots_seen
FROM ranked r
JOIN unioned u ON u.host = r.host AND u.port = r.port
WHERE r.rn = 1
"""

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
counts AS (
    SELECT host, COUNT(*) AS port_count
    FROM inventory
    WHERE {kind_filter}
    GROUP BY host
)
SELECT r.target_id, r.host, r.port, r.authority, r.kind, r.arm, r.snapshot,
       r.resolution_status, r.liveness, r.mcp_state, r.framework,
       r.cors_scope, r.evidence, r.dark_hosts, r.rdap_status,
       r.verdict_takeoverable, r.verdict_method, r.verdict_platform,
       r.verdict_confidence, r.verdict_review, r.provenance, r.checked_at,
       r.probe_at, r.sources, r.snapshots_seen, c.port_count
FROM ranked r
JOIN counts c ON c.host = r.host
WHERE r.host_rn = 1
"""


INVENTORY_HOST_VIEW_SQL = _host_rollup_sql("inventory_host", "kind != 'ip'")
INVENTORY_IP_HOST_VIEW_SQL = _host_rollup_sql("inventory_ip_host", "kind = 'ip'")

INVENTORY_EXCLUDED_IP_VIEW_SQL = f"""
CREATE VIEW inventory_excluded_ip AS
SELECT *, '{IP_EXCLUSION_REASON}' AS exclusion_reason
FROM inventory
WHERE kind = 'ip'
"""

_VIEWS = ("inventory_excluded_ip", "inventory_ip_host", "inventory_host", "inventory")


def ensure_views(conn):
    """(Re)create the inventory views on `conn`. Drops in dependency order
    (the two derived views before the base one) then recreates in the
    reverse order, so calling this again after a reload never fails on a
    stale definition and never leaves a half-dropped set.
    """
    for name in _VIEWS:
        conn.execute(f"DROP VIEW IF EXISTS {name}")
    conn.execute(INVENTORY_VIEW_SQL)
    conn.execute(INVENTORY_HOST_VIEW_SQL)
    conn.execute(INVENTORY_IP_HOST_VIEW_SQL)
    conn.execute(INVENTORY_EXCLUDED_IP_VIEW_SQL)
