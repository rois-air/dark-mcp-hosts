import ast
import os
import sqlite3

import pytest

from analysis import classify, derivations, derive, inventory, load, sql

HERE = os.path.dirname(__file__)
FIXTURE_REGISTRY = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_registry")
FIXTURE_WEB = os.path.join(HERE, "fixtures", "analysis_snapshot_d06_web")
FIXTURE_UNTIERED = os.path.join(HERE, "fixtures", "analysis_snapshot_d26_untiered")
FIXTURE_D22 = os.path.join(HERE, "fixtures", "analysis_snapshot_d22_extra")
FIXTURE_D40_A = os.path.join(HERE, "fixtures", "analysis_snapshot_d40_corrupt")
FIXTURE_D40_B = os.path.join(HERE, "fixtures", "analysis_snapshot_d40_corrupt_2")


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_REGISTRY, path)
    load.load_snapshot(FIXTURE_WEB, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
    finally:
        conn.close()
    return path


@pytest.fixture
def conn(db_path):
    c = sqlite3.connect(db_path)
    yield c
    c.close()


def _assert_reproduces_via_d05(card, db_path):
    result = sql.run_sql(card.sql, db_path=db_path)
    assert result.columns == card.columns
    assert list(result.rows) == list(card.rows)


# --- evidence_tier_by_target -------------------------------------------------

def test_evidence_tiers_sum_exactly_to_not_mcp_unverified_count(conn, db_path):
    card = derivations.evidence_tier_by_target(conn)
    assert card.columns == ["description", "tier", "targets"]
    total_not_mcp_unverified = conn.execute(
        "SELECT count(*) FROM inventory WHERE mcp_state = 'NOT_MCP_UNVERIFIED'"
    ).fetchone()[0]
    assert sum(row[-1] for row in card.rows) == total_not_mcp_unverified
    _assert_reproduces_via_d05(card, db_path)


def test_multi_source_target_counted_once_at_its_highest_tier(conn):
    # multisrc-notmcp.example.net carries a low-tier AND a high-tier source
    # on the same row - it must land in 'high' only, never inflate 'low' too.
    by_tier = {}
    for _description, tier, targets in derivations.evidence_tier_by_target(conn).rows:
        by_tier[tier] = by_tier.get(tier, 0) + targets
    assert by_tier == {"low": 1, "medium": 1, "high": 1}


def test_untiered_evidence_lands_in_a_named_bucket_not_dropped(db_path):
    # A second, isolated snapshot carrying only evidence strings with NO
    # tier prefix at all (the censys_web aggregate marker, a registry
    # survey listing) - the exact shape that a `tier_rank IS NOT NULL`
    # filter silently dropped (published defect: 13,897 of 15,911 rows on
    # the live DB, understating the card's own population 7.9x).
    load.load_snapshot(FIXTURE_UNTIERED, db_path)
    conn = sqlite3.connect(db_path)
    try:
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
        card = derivations.evidence_tier_by_target(conn)
        total_not_mcp_unverified = conn.execute(
            "SELECT count(*) FROM inventory WHERE mcp_state = 'NOT_MCP_UNVERIFIED'"
        ).fetchone()[0]
        assert sum(row[-1] for row in card.rows) == total_not_mcp_unverified
        by_tier = {row[1] for row in card.rows}
        assert "untiered" in by_tier
        untiered_rows = [row for row in card.rows if row[1] == "untiered"]
        assert sum(row[-1] for row in untiered_rows) == 2
        descriptions = {row[0] for row in untiered_rows}
        assert "A Censys web-property aggregate flagged an MCP marker (no per-endpoint detail)" in descriptions
        assert "Listed by a third-party registry survey" in descriptions
        _assert_reproduces_via_d05(card, db_path)
    finally:
        conn.close()


# --- residue_path_count_distribution (D50) -----------------------------------

FIXTURE_D50_RESIDUE = os.path.join(HERE, "fixtures", "analysis_snapshot_d50_residue_paths")


def _load_d50_residue_conn(tmp_path):
    db_path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_D50_RESIDUE, db_path)
    conn = sqlite3.connect(db_path)
    inventory.ensure_views(conn)
    derive.ensure_view(conn)
    conn.commit()
    return conn, db_path


def test_residue_path_count_distribution_measures_a_real_spread_not_a_constant(tmp_path):
    # D50's own defect: the caveat used to name "six" as "a fixed
    # engineering fact ... never a census measurement that could drift".
    # This fixture's 5 high-tier NOT_MCP_UNVERIFIED targets carry 6/6/6/2/9
    # distinct captured paths - a spread, never a single value - so the
    # measurement is demonstrably not a constant.
    conn, db_path = _load_d50_residue_conn(tmp_path)
    try:
        card = derivations.residue_path_count_distribution(conn)
        assert card.columns == ["paths_probed", "targets"]
        assert dict(card.rows) == {2: 1, 6: 3, 9: 1}
        _assert_reproduces_via_d05(card, db_path)
    finally:
        conn.close()


def test_residue_path_count_distribution_sums_to_the_high_tier_count(tmp_path):
    conn, _db_path = _load_d50_residue_conn(tmp_path)
    try:
        evidence_card = derivations.evidence_tier_by_target(conn)
        high_targets = sum(row[-1] for row in evidence_card.rows if row[-2] == "high")
        distribution = derivations.residue_path_count_distribution(conn).rows
        assert sum(n for _p, n in distribution) == high_targets == 5
    finally:
        conn.close()


# --- domain_shape -------------------------------------------------------------

def test_domain_shape_partitions_the_distinct_hostnames(conn, db_path):
    card = derivations.domain_shape(conn)
    total_hostnames = conn.execute("SELECT count(DISTINCT host) FROM inventory").fetchone()[0]
    assert sum(hostnames for _, hostnames in card.rows) == total_hostnames
    _assert_reproduces_via_d05(card, db_path)


def test_domain_shape_buckets_match_the_fixture_by_construction(conn):
    by_class = dict(derivations.domain_shape(conn).rows)
    assert by_class == {
        "CUSTOM_DOMAIN": 6, "PAAS_TENANT": 4, "DYNAMIC_DNS": 1,
        "IP_LITERAL": 1, "PROVIDER_RDNS": 1,
    }


# --- paas_zone_by_watchlist ---------------------------------------------------

def test_zero_row_watchlist_zone_appears_with_a_reason(conn):
    rows = {row[0]: row[1:] for row in derivations.paas_zone_by_watchlist(conn).rows}
    assert "deno.dev" in rows
    probed, mcp_present, open_count, seen_by = rows["deno.dev"]
    assert probed == 0
    assert seen_by == "not seeded by any arm"


def test_every_watchlist_zone_renders_even_at_zero(conn):
    zones_rendered = {row[0] for row in derivations.paas_zone_by_watchlist(conn).rows}
    assert zones_rendered == classify.ZONE_WATCHLIST


def test_zone_probed_by_one_arm_is_not_claimed_absent(conn):
    # workers.dev is registry-only in this fixture - the corrected bug this
    # replaces claimed a name-sourced-arm zone was absent from the whole seed.
    rows = {row[0]: row[1:] for row in derivations.paas_zone_by_watchlist(conn).rows}
    probed, mcp_present, open_count, seen_by = rows["workers.dev"]
    assert probed == 2
    assert seen_by == "registry only"


def test_zone_seeded_by_both_arms_names_both(conn):
    rows = {row[0]: row[1:] for row in derivations.paas_zone_by_watchlist(conn).rows}
    probed, mcp_present, open_count, seen_by = rows["azurecontainerapps.io"]
    assert probed == 2
    assert mcp_present == 2
    assert open_count == 1
    assert "registry" in seen_by and "censys_web" in seen_by


def test_paas_zone_watchlist_reproduces_via_d05(conn, db_path):
    _assert_reproduces_via_d05(derivations.paas_zone_by_watchlist(conn), db_path)


# --- D44: paas_zone is a stored column, not a per-query LIKE join ------------

def test_zone_card_sql_contains_no_like_against_the_watchlist(conn):
    query = derivations.paas_zone_by_watchlist(conn).sql
    assert "LIKE" not in query.upper()


def test_paas_zone_case_sql_has_exactly_one_call_site_outside_its_own_module():
    # The old design had TWO independent implementations of "does this
    # authority belong to this zone" - derivations.paas_zone_case_sql (used
    # by targets.py) and paas_zone_by_watchlist's own LIKE-join. D44 collapses
    # to one: paas_zone_case_sql is called from exactly one place (derive.py,
    # building the stored column) - never re-implemented or re-called
    # per-query anywhere else in the package.
    import inspect
    from analysis import cards, chat, classify, derivations, funnel, load, runs, sql, targets

    modules = (
        cards, chat, classify, derivations, derive, funnel, inventory,
        load, runs, sql, targets,
    )
    call_sites = []
    for module in modules:
        if module is derivations:
            continue  # its own definition, not a call site
        source = inspect.getsource(module)
        if "paas_zone_case_sql(" in source:
            call_sites.append(module.__name__)
    assert call_sites == ["analysis.derive"]


def test_paas_zone_by_watchlist_rows_are_byte_identical_to_the_old_like_join(conn):
    # Re-derive the OLD (pre-D44) LIKE-join query inline and assert it
    # produces the exact same rows as the new stored-column GROUP BY, on the
    # same fixture data - the requirement is that switching mechanisms never
    # changes what a reader sees.
    watchlist_values = ", ".join(f"('{zone}')" for zone in sorted(classify.ZONE_WATCHLIST))
    old_query = f"""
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
    old_rows = conn.execute(old_query).fetchall()
    new_rows = derivations.paas_zone_by_watchlist(conn).rows
    assert list(new_rows) == old_rows


# --- D48: target-vs-name grain, watchlist scope, external partition total ----

FIXTURE_D48_DEDUP = os.path.join(HERE, "fixtures", "analysis_snapshot_d48_paas_dedup")


@pytest.fixture
def d48_conn(tmp_path):
    path = str(tmp_path / "d48.sqlite")
    load.load_snapshot(FIXTURE_D48_DEDUP, path)
    c = sqlite3.connect(path)
    inventory.ensure_views(c)
    derive.ensure_view(c)
    c.commit()
    yield c
    c.close()


def test_paas_zone_by_watchlist_counts_distinct_hosts_not_rows(d48_conn):
    # dedup1.workers.dev is probed on two ports (443 and 80), both
    # MCP-present, and must count as ONE name - the grain the story's
    # heading claims ("names"), not the row/target grain the pre-fix query
    # actually counted.
    rows = {row[0]: row[1:] for row in derivations.paas_zone_by_watchlist(d48_conn).rows}
    probed, mcp_present, open_count, _seen_by = rows["workers.dev"]
    assert (probed, mcp_present, open_count) == (3, 2, 1)


def test_paas_zone_mcp_present_by_arm_applies_the_watchlist_filter(d48_conn):
    # D48: the pre-fix query read `WHERE paas_zone IS NOT NULL` - every one
    # of classify.PAAS_ZONES's 37 zones, not the 22-zone
    # classify.ZONE_WATCHLIST the card's own gloss claims. leaky.appspot.com
    # (appspot.com is PAAS_TENANT but not on the watchlist) must not move
    # this figure.
    assert "appspot.com" not in classify.ZONE_WATCHLIST
    rows = derivations.paas_zone_mcp_present_by_arm(d48_conn).rows
    assert rows == [("shodan", 3, 2)]


FIXTURE_D76_OPEN_DEFINITION = os.path.join(HERE, "fixtures", "analysis_snapshot_d76_open_definition")


def test_paas_zone_open_count_matches_access_open_not_just_mcp_open(tmp_path):
    # D76: open_count used to require mcp_state='MCP_OPEN' directly, a
    # narrower population than access='OPEN' (MCP_OPEN OR
    # MCP_OPEN_UNCONFIRMED). Each of these six zones carries exactly one
    # MCP_OPEN_UNCONFIRMED host and zero plain-MCP_OPEN hosts - open_count
    # must still read 1, not 0.
    path = str(tmp_path / "d76.sqlite")
    load.load_snapshot(FIXTURE_D76_OPEN_DEFINITION, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
        rows = {row[0]: row[1:] for row in derivations.paas_zone_by_watchlist(conn).rows}
        for zone in (
            "koyeb.app", "workers.dev", "up.railway.app",
            "fly.dev", "zeabur.app", "azurecontainerapps.io",
        ):
            _probed, _mcp_present, open_count, _seen_by = rows[zone]
            assert open_count == 1, zone
        # the plain-MCP_OPEN control zone must still count as open too.
        _probed, _mcp_present, open_count, _seen_by = rows["netlify.app"]
        assert open_count == 1
    finally:
        conn.close()


def test_paas_zone_watchlist_total_is_independent_of_the_by_zone_breakdown(d48_conn):
    # D48 requirement 5: the two queries are written separately (one is a
    # single aggregate, the other a per-zone GROUP BY) so they can actually
    # disagree if a future edit drops the watchlist filter from just one of
    # them - here, on real data, they still agree.
    card = derivations.paas_zone_by_watchlist(d48_conn)
    by_zone_total = sum(row[2] for row in card.rows)
    assert derivations.paas_zone_watchlist_mcp_present_total(d48_conn) == by_zone_total == 2


# --- dark_definitions ----------------------------------------------------------

def test_dark_definitions_side_by_side(conn, db_path):
    card = derivations.dark_definitions(conn)
    by_def = {row[0]: row[1:] for row in card.rows}
    assert by_def["narrow"] == (1, 1)  # dark-narrow.example.com (NO_DNS) only
    assert by_def["wide"] == (2, 2)  # + dark-wide.example.io (DEAD_A_RECORD)
    _assert_reproduces_via_d05(card, db_path)


# --- dark_field_disagreement (D22) ----------------------------------------------

@pytest.fixture
def d22_db_path(tmp_path):
    path = str(tmp_path / "d22.sqlite")
    load.load_snapshot(FIXTURE_D22, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
    finally:
        conn.close()
    return path


@pytest.fixture
def d22_conn(d22_db_path):
    c = sqlite3.connect(d22_db_path)
    yield c
    c.close()


def test_dark_field_disagreement_counts_each_field_and_the_gap(d22_conn, d22_db_path):
    card = derivations.dark_field_disagreement(d22_conn)
    assert card.columns == ["field", "hostnames", "probe_targets"]
    by_field = {row[0]: row[1:] for row in card.rows}
    # resolution_status: status-only-dark.example, agree-dark.example
    assert by_field["resolution_status"] == (2, 2)
    # host_dark_reason: field-only-dark.example, impossible-handshake.example,
    # agree-dark.example
    assert by_field["host_dark_reason"] == (3, 3)
    # disagreement: status-only-dark.example, field-only-dark.example,
    # impossible-handshake.example - agree-dark.example and agree-alive.example
    # are excluded, both fields agree on them
    assert by_field["disagreement"] == (3, 3)
    # impossible: impossible-handshake.example only - HTTP_OK + MCP_AUTH_PROTECTED
    # while dark_hosts claims the name has no DNS record at all
    assert by_field["impossible_handshake_marked_dark"] == (1, 1)
    _assert_reproduces_via_d05(card, d22_db_path)


def test_dark_field_disagreement_only_reads_a_hosts_own_entry(d22_conn):
    # field-only-dark.example's dark_hosts entry names itself, not some other
    # alias - the EXISTS check must match on inventory.host, not just "any
    # entry present".
    row = d22_conn.execute(
        "SELECT dark_hosts FROM inventory WHERE host = 'field-only-dark.example'"
    ).fetchone()
    assert row[0] == '[{"host": "field-only-dark.example", "reason": "DANGLING_CNAME"}]'


# --- D98: impossible_handshake_marked_dark must be a SUBSET of disagreement ----

FIXTURE_D98 = os.path.join(HERE, "fixtures", "analysis_snapshot_d98_impossible_not_subset")


@pytest.fixture
def d98_db_path(tmp_path):
    path = str(tmp_path / "d98.sqlite")
    load.load_snapshot(FIXTURE_D98, path)
    conn = sqlite3.connect(path)
    try:
        inventory.ensure_views(conn)
        derive.ensure_view(conn)
        conn.commit()
    finally:
        conn.close()
    return path


@pytest.fixture
def d98_conn(d98_db_path):
    c = sqlite3.connect(d98_db_path)
    yield c
    c.close()


def _dark_field_disagreement_host_sets(conn):
    """Host sets, not counts - so containment is checked as a SET RELATION
    against the live DB rather than comparing two totals (a future one-sided
    grain change could shift both totals by the same amount and still pass
    an equality check)."""
    per_host = """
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
)
"""
    disagreeing = {
        row[0]
        for row in conn.execute(
            per_host + "SELECT host FROM host_agg WHERE status_any != field_any"
        )
    }
    impossible = {
        row[0]
        for row in conn.execute(
            per_host
            + "SELECT DISTINCT host FROM per_host WHERE by_host_dark_reason AND "
            "NOT by_resolution_status AND liveness = 'HTTP_OK' AND "
            "mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED') AND "
            "host IN (SELECT host FROM host_agg WHERE status_any != field_any)"
        )
    }
    return disagreeing, impossible


def test_impossible_bucket_reproduces_the_defect_on_the_raw_row_grain(d98_conn):
    # AC precondition: on the RAW row-grain predicate (pre-D98), the fixture
    # must actually put a host outside the host-grain disagreement set into
    # the impossible bucket - else this fixture would pass vacuously.
    disagreeing, _ = _dark_field_disagreement_host_sets(d98_conn)
    raw_impossible_hosts = {
        row[0]
        for row in d98_conn.execute(
            "SELECT DISTINCT host FROM inventory WHERE liveness = 'HTTP_OK' "
            "AND mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED')"
        )
    }
    assert "shadowed-impossible.example" in raw_impossible_hosts
    assert "shadowed-impossible.example" not in disagreeing, (
        "fixture's shadowed host must agree at the host grain (dark on both "
        "fields via its second port), or the gap this test guards cannot "
        "reproduce"
    )


def test_impossible_bucket_is_a_subset_of_disagreement(d98_conn):
    card = derivations.dark_field_disagreement(d98_conn)
    by_field = {row[0]: row[1] for row in card.rows}
    # shadowed-impossible.example is impossible on its :443 row alone but
    # AGREES at the host grain (its :8443 row is dark under both fields) -
    # it must be excluded from the impossible bucket, not just undercounted.
    assert by_field["disagreement"] == 2
    assert by_field["impossible_handshake_marked_dark"] == 1

    disagreeing, impossible = _dark_field_disagreement_host_sets(d98_conn)
    assert "shadowed-impossible.example" not in impossible
    assert impossible <= disagreeing
    assert impossible == {"impossible-handshake.example"}
    assert disagreeing == {"status-only-dark.example", "impossible-handshake.example"}


# --- D114: probe_targets must count EVERY record the predicate satisfies, --
# --- not just the ones whose host also survives the hostnames containment -

def test_impossible_row_probe_targets_counts_every_record_not_just_contained_hosts(d98_conn, d98_db_path):
    # Two DIFFERENT derivations, independent of the card's own query:
    #  - hostnames: distinct hosts, CONTAINED to the disagreement set (D98,
    #    unchanged) - shadowed-impossible.example's host_agg agrees, so it's
    #    excluded here.
    #  - probe_targets: raw row count over the SAME predicate, with NO
    #    containment filter at all - shadowed-impossible.example:443 is
    #    exactly as impossible as impossible-handshake.example:443 even
    #    though its host disagrees with nothing.
    disagreeing, impossible_hosts = _dark_field_disagreement_host_sets(d98_conn)
    raw_impossible_rows = d98_conn.execute(
        "SELECT count(*) FROM inventory WHERE liveness = 'HTTP_OK' "
        "AND mcp_state IN ('MCP_OPEN', 'MCP_AUTH_PROTECTED') "
        "AND EXISTS (SELECT 1 FROM json_each(dark_hosts) je WHERE "
        "json_valid(je.value) AND json_extract(je.value, '$.host') = inventory.host "
        "AND json_extract(je.value, '$.reason') IN ('NO_DNS', 'DANGLING_CNAME')) "
        "AND resolution_status NOT IN ('NO_DNS', 'DANGLING_CNAME')"
    ).fetchone()[0]

    card = derivations.dark_field_disagreement(d98_conn)
    by_field = {row[0]: (row[1], row[2]) for row in card.rows}
    hostnames, probe_targets = by_field["impossible_handshake_marked_dark"]

    # the two cells must come from two DIFFERENT populations - a single
    # number cannot honestly satisfy both.
    assert hostnames != probe_targets
    assert hostnames == len(impossible_hosts) == 1
    assert probe_targets == raw_impossible_rows == 2

    # regression guard: hostnames must stay CONTAINED (D98) even though
    # probe_targets is now uncontained - restoring the pre-D98 uncontained
    # reading to the hostnames cell must not silently pass this test.
    assert hostnames <= len(disagreeing)

    # the card's own query, re-executed, reproduces both cells exactly.
    result = sql.run_sql(card.sql, db_path=d98_db_path)
    by_field_reexec = {row[0]: (row[1], row[2]) for row in result.rows}
    assert by_field_reexec["impossible_handshake_marked_dark"] == (hostnames, probe_targets)


# --- rdap_coverage_from_verdicts (D47: host-grain rollup undercounted) ---------

FIXTURE_D47 = os.path.join(HERE, "fixtures", "analysis_snapshot_d47_rollup")


@pytest.fixture
def d47_db_path(tmp_path):
    path = str(tmp_path / "d47.sqlite")
    load.load_snapshot(FIXTURE_D47, path)
    return path


@pytest.fixture
def d47_conn(d47_db_path):
    c = sqlite3.connect(d47_db_path)
    yield c
    c.close()


def test_rdap_coverage_counts_a_verdict_on_a_non_representative_port(d47_conn):
    # hidden-verdict.example: :443 (MCP_OPEN) wins inventory_host_derived's
    # state-strength rollup and carries no verdict; the only verdict
    # (INCONCLUSIVE) sits on :8085, which loses the rollup. The old
    # inventory_host_derived-grain query would read this host's rdap_status
    # as NULL and miss it entirely.
    coverage = derivations.rdap_coverage_from_verdicts(d47_conn)
    assert coverage == {"checked": 3, "registered": 2, "unregistered": 0, "inconclusive": 1}


def test_rdap_coverage_picks_the_most_informative_status_across_ports(d47_conn):
    # dual-verdict.example carries a verdict on BOTH ports - REGISTERED on
    # the losing port (:80), UNREGISTERED on the winning one (:443). Picking
    # "whichever port happens to carry a verdict" isn't enough here since
    # both do; the fix must prefer the more informative REGISTERED over
    # UNREGISTERED, not just whatever the rollup's representative port says.
    row = d47_conn.execute(
        "SELECT rdap_status FROM inventory WHERE host = 'dual-verdict.example' AND port = 443"
    ).fetchone()
    assert row[0] == "UNREGISTERED"  # the representative port's OWN status
    coverage = derivations.rdap_coverage_from_verdicts(d47_conn)
    assert coverage["registered"] == 2  # dual-verdict.example + plain-dark.example
    assert coverage["unregistered"] == 0


def test_rdap_coverage_matches_the_documented_name_grain_query(d47_conn):
    # Requirement 1's own literal spec: count(DISTINCT host) WHERE kind<>'ip'
    # AND rdap_status IS NOT NULL, over `inventory` - independently
    # re-derived here rather than trusting the function's own SQL text.
    independent = d47_conn.execute(
        "SELECT count(DISTINCT host) FROM inventory WHERE kind != 'ip' AND rdap_status IS NOT NULL"
    ).fetchone()[0]
    assert derivations.rdap_coverage_from_verdicts(d47_conn)["checked"] == independent


def test_rdap_coverage_would_have_undercounted_over_the_old_host_grain_rollup(d47_conn):
    # Documents the historical regression: the pre-D47 query, reproduced here
    # verbatim (never imported - it no longer exists in derivations.py), used
    # to undercount by dropping hidden-verdict.example entirely (rdap_status
    # NULL on the port that won `inventory_host_derived`'s old, sole
    # mcp_state-strength ranking) and by flipping dual-verdict.example's
    # status to whatever THAT port's own rdap_status happened to be.
    #
    # RV09 gave inventory_host_derived's verdict_*/rdap_status columns their
    # own independent ranking (by verdict_confidence, ties broken by port
    # ascending) - the same fix targets.py's takeover column needed. That
    # repairs both cases on THIS fixture too: hidden-verdict.example's one
    # real verdict now wins its own ranking, and dual-verdict.example's tie
    # (both ports carry a 'low'-confidence verdict) breaks toward the lower
    # port number (80, REGISTERED) rather than the state winner (443,
    # UNREGISTERED). That tie-break is a coincidence of port numbering, not
    # "prefer the more informative status" - derivations.rdap_coverage_from_
    # verdicts is still the only function actually applying that rule, and
    # remains the sanctioned source for this count (division of labor: a
    # match on this fixture is not proof `inventory_host_derived` is safe to
    # query directly for coverage in general).
    old_buggy_sql = (
        "SELECT rdap_status, count(*) FROM inventory_host_derived "
        "WHERE rdap_status IS NOT NULL GROUP BY rdap_status"
    )
    old = dict(d47_conn.execute(old_buggy_sql).fetchall())
    assert old == {"INCONCLUSIVE": 1, "REGISTERED": 2}  # hidden-verdict, dual-verdict, plain-dark
    fixed = derivations.rdap_coverage_from_verdicts(d47_conn)
    assert fixed == {"checked": 3, "registered": 2, "unregistered": 0, "inconclusive": 1}


def test_rdap_coverage_never_counts_ip_literal_rows(d47_conn):
    # No kind='ip' row exists in this fixture, so this pins the WHERE clause
    # itself rather than relying on the fixture's absence of one to pass
    # trivially: an IP-literal row with an rdap_status must still be
    # excluded, matching header_counts' own `names` denominator (D33).
    d47_conn.execute(
        "INSERT INTO inventory (target_id, host, port, authority, kind, arm, snapshot, "
        "resolution_status, liveness, mcp_state, rdap_status, sources, snapshots_seen) "
        "VALUES ('203.0.113.5:443', '203.0.113.5', 443, '203.0.113.5', 'ip', 'shodan', "
        "'analysis_snapshot_d47_rollup', 'ALIVE_MCP', 'HTTP_OK', 'MCP_OPEN', 'REGISTERED', "
        "'[]', '[]')"
    )
    coverage = derivations.rdap_coverage_from_verdicts(d47_conn)
    assert coverage == {"checked": 3, "registered": 2, "unregistered": 0, "inconclusive": 1}


# --- takeoverable_from_verdicts / overstatement_candidates (D51) --------------

def test_takeoverable_from_verdicts_counts_by_host_any_port_wins(d47_conn):
    # dual-verdict.example is takeoverable on :80 but not :443 - a host-grain
    # MAX must count it takeoverable once, not lose it to whichever port a
    # rollup happens to represent it by (the same D47 grain rule as RDAP
    # coverage above). plain-dark.example is takeoverable outright,
    # hidden-verdict.example is judged but not takeoverable.
    stats = derivations.takeoverable_from_verdicts(d47_conn)
    assert stats == {"judged": 3, "takeoverable": 2}


def test_takeoverable_from_verdicts_matches_an_independent_name_grain_count(d47_conn):
    independent_judged = d47_conn.execute(
        "SELECT count(DISTINCT host) FROM inventory WHERE kind != 'ip' AND verdict_takeoverable IS NOT NULL"
    ).fetchone()[0]
    assert derivations.takeoverable_from_verdicts(d47_conn)["judged"] == independent_judged


def test_overstatement_candidates_finds_a_takeoverable_verdict_with_a_live_resolution(d47_conn):
    # dual-verdict.example:80 - verdict_takeoverable=1, resolution_status
    # ALIVE_NOT_MCP: judged takeoverable, yet this census's own probe finds
    # it alive today. plain-dark.example is also takeoverable but its
    # resolution_status is NO_DNS - not a candidate.
    assert derivations.overstatement_candidates(d47_conn) == ["dual-verdict.example"]


def test_overstatement_candidates_empty_when_no_row_has_the_shape(conn):
    # The D06 fixture pair carries no verdicts at all - a census with no
    # qualifying row must derive an empty list, never a stale example.
    assert derivations.overstatement_candidates(conn) == []


# --- drill_state_distribution (D21) ---------------------------------------------

def test_drill_state_distribution_partitions_the_run_and_reproduces_via_d05(conn, db_path):
    card = derivations.drill_state_distribution(conn, "analysis_snapshot_d06_registry", top_n=4)
    total_targets = conn.execute(
        "SELECT count(*) FROM state WHERE snapshot='analysis_snapshot_d06_registry'"
    ).fetchone()[0]
    assert sum(row[1] for row in card.rows) == total_targets
    _assert_reproduces_via_d05(card, db_path)


def test_drill_state_distribution_collapses_beyond_top_n_into_one_row(conn):
    card = derivations.drill_state_distribution(conn, "analysis_snapshot_d06_registry", top_n=1)
    assert any(row[0].endswith("further states") for row in card.rows)
    assert len(card.rows) == 2  # the top state + one collapsed row


def test_drill_state_distribution_with_fewer_states_than_top_n_has_no_further_row(conn):
    card = derivations.drill_state_distribution(conn, "analysis_snapshot_d06_registry", top_n=99)
    assert not any(row[0].endswith("further states") for row in card.rows)


def test_drill_state_distribution_pct_column_is_a_formatted_percentage(conn):
    card = derivations.drill_state_distribution(conn, "analysis_snapshot_d06_registry")
    assert all(row[2].endswith("%") for row in card.rows)


def test_drill_state_distribution_carries_a_meaning_column_matching_state_gloss(conn):
    # D57: the mockup's #drill state table has a 4th "Meaning" column - it
    # used to only exist by being concatenated into the State cell by the
    # renderer (runs.py's `gloss={"state": ...}`), never as real data here.
    card = derivations.drill_state_distribution(conn, "analysis_snapshot_d06_registry", top_n=4)
    assert card.columns == ["state", "targets", "pct", "meaning"]
    for state, _targets, _pct, meaning in card.rows:
        if state in derive.STATE_GLOSS:
            assert meaning == derive.STATE_GLOSS[state]
        else:
            assert meaning == "expand for the full partition"


# --- seedless_state_reconciliation (D40) --------------------------------------

@pytest.fixture
def d40_db_path(tmp_path):
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_D40_A, path)
    load.load_snapshot(FIXTURE_D40_B, path)
    return path


@pytest.fixture
def d40_conn(d40_db_path):
    c = sqlite3.connect(d40_db_path)
    yield c
    c.close()


def test_seedless_state_reconciliation_splits_corrupted_from_unexplained(d40_conn):
    rec = derivations.seedless_state_reconciliation(d40_conn)
    # 3 rows (one per run that saw a seed-less target - the corrupted one is
    # repeated across both D40 fixtures), 2 distinct (host,port) pairs.
    assert rec["total"] == 3
    assert rec["distinct_count"] == 2
    assert rec["by_snapshot"] == {
        "analysis_snapshot_d40_corrupt": 2, "analysis_snapshot_d40_corrupt_2": 1,
    }
    assert rec["corrupted"] == ["fixturehost.examplemcp:443"]
    assert rec["unexplained"] == ["d40-unexplained.example:443"]


def test_seedless_state_reconciliation_reproduces_its_own_sql_via_d05(d40_conn, d40_db_path):
    result = sql.run_sql(derivations.SEEDLESS_STATE_SQL, db_path=d40_db_path)
    assert len(result.rows) == 3


def test_seedless_state_reconciliation_never_scans_state_or_seed_directly(d40_conn):
    # D40's reconciliation feeds funnel.py's render path, which is guarded
    # against base-table scans (D18/D34) - it must read the small
    # materialised `seedless_state` table inventory.py builds at load time,
    # never `state`/`seed` directly.
    executed = []
    d40_conn.set_trace_callback(executed.append)
    try:
        derivations.seedless_state_reconciliation(d40_conn)
    finally:
        d40_conn.set_trace_callback(None)
    for stmt in executed:
        assert "FROM state" not in stmt and "JOIN state" not in stmt
        assert "FROM seed " not in stmt and "JOIN seed" not in stmt


# --- unprobed_seed_count / seed_row_count (RV07) ------------------------------

FIXTURE_RV07_UNPROBED = os.path.join(HERE, "fixtures", "analysis_snapshot_rv07_unprobed")


def test_unprobed_seed_count_is_zero_when_every_seed_row_has_a_state_row(conn):
    # FIXTURE_REGISTRY + FIXTURE_WEB (the shared `conn` fixture) carry no
    # seed-but-unprobed rows - the real-census baseline RV07 is filed
    # against (0 seeded-but-unprobed on every frozen snapshot today).
    assert derivations.unprobed_seed_count(conn) == 0


def test_unprobed_seed_count_is_nonzero_on_a_fixture_built_to_have_one(tmp_path):
    # RV07 acceptance criterion: a fixture with a seeded target and no
    # matching state row must make this figure non-zero, so the panel's
    # "every seeded target was probed" identity claim is a queried fact,
    # never an assumption baked into the label.
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RV07_UNPROBED, path)
    c = sqlite3.connect(path)
    try:
        assert derivations.unprobed_seed_count(c) == 1
    finally:
        c.close()


def test_unprobed_seed_count_never_scans_state_or_seed_directly(d40_conn):
    # Same D18/D34 render-path guard seedless_state_reconciliation follows -
    # this must read the small materialised `unprobed_seed` table, never
    # `state`/`seed` directly.
    executed = []
    d40_conn.set_trace_callback(executed.append)
    try:
        derivations.unprobed_seed_count(d40_conn)
    finally:
        d40_conn.set_trace_callback(None)
    for stmt in executed:
        assert "FROM state" not in stmt and "JOIN state" not in stmt
        assert "FROM seed " not in stmt and "JOIN seed" not in stmt


def test_seed_row_count_sums_raw_seed_rows_across_snapshots(tmp_path):
    # D38's own reconciliation shape: raw seed rows sum to MORE than the
    # deduplicated target count whenever a target is seeded by more than
    # one loaded snapshot (67,817 vs 65,659 on the real census). FIXTURE_D40_A
    # carries 2 seed rows, FIXTURE_D40_B carries 1 - 3 raw rows total.
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_D40_A, path)
    load.load_snapshot(FIXTURE_D40_B, path)
    c = sqlite3.connect(path)
    try:
        assert derivations.seed_row_count(c) == 3
    finally:
        c.close()


# --- scanner_ptr_label_candidates (RV22) --------------------------------------

FIXTURE_RV22 = os.path.join(HERE, "fixtures", "analysis_snapshot_rv22_scanner_label")


@pytest.fixture
def rv22_conn(tmp_path):
    path = str(tmp_path / "census.sqlite")
    load.load_snapshot(FIXTURE_RV22, path)
    c = sqlite3.connect(path)
    yield c
    c.close()


def test_scanner_ptr_label_flags_the_coppertruth_worked_example(rv22_conn):
    # DASHBOARD.md's own RV20/RV22 worked example: coppertruth.net reached
    # this census only as a Shodan PTR-derived hostname on 193.38.34.174,
    # whose TLS cert was actually issued for mcp.bovo.com.tr - the name the
    # server was really configured to answer as.
    assert derivations.scanner_ptr_label_candidates(rv22_conn) == {"coppertruth.net"}


def test_scanner_ptr_label_does_not_flag_the_real_served_name(rv22_conn):
    # mcp.bovo.com.tr IS the cert's own subject - it must never be flagged,
    # even though it shares a connect_ip and an alias list with the label
    # that IS flagged.
    flagged = derivations.scanner_ptr_label_candidates(rv22_conn)
    assert "mcp.bovo.com.tr" not in flagged


def test_scanner_ptr_label_requires_ptr_evidence_not_just_a_cert_mismatch(rv22_conn):
    # censys-mismatch.example: authority != cert CN, exactly the shape a
    # naive "shares a cert with someone else" rule would flag - but it
    # carries no shodan_ptr evidence at all, so it must stay unflagged.
    flagged = derivations.scanner_ptr_label_candidates(rv22_conn)
    assert "censys-mismatch.example" not in flagged


def test_scanner_ptr_label_requires_a_confirming_alias_not_just_a_mismatch(rv22_conn):
    # weak-mismatch.example: ptr=true and a mismatch, but no alias on that
    # same record equals the cert CN - a bare mismatch is not enough
    # evidence on its own, so this must stay unflagged too.
    flagged = derivations.scanner_ptr_label_candidates(rv22_conn)
    assert "weak-mismatch.example" not in flagged


def test_scanner_ptr_label_does_not_flag_a_ptr_hostname_that_already_matches_its_cert(rv22_conn):
    flagged = derivations.scanner_ptr_label_candidates(rv22_conn)
    assert "ptr-but-matches.example" not in flagged


def test_scanner_ptr_label_can_be_scoped_to_a_host_list(rv22_conn):
    assert derivations.scanner_ptr_label_candidates(
        rv22_conn, hosts=["mcp.bovo.com.tr", "weak-mismatch.example"]
    ) == set()
    assert derivations.scanner_ptr_label_candidates(
        rv22_conn, hosts=["coppertruth.net", "mcp.bovo.com.tr"]
    ) == {"coppertruth.net"}


def test_scanner_ptr_label_empty_host_list_returns_empty_without_querying(rv22_conn):
    assert derivations.scanner_ptr_label_candidates(rv22_conn, hosts=[]) == set()


def test_provenance_scanner_ptr_label_branch_is_unreachable_on_this_seed_shape():
    # RV22's own finding, pinned as a regression: `s4_takeover._provenance`
    # (upstream-owned - DASHBOARD.md's division of labor forbids any story
    # on this branch from editing s4_takeover.py, so this test only ever
    # imports and calls the existing function) requires kind=='ip' AND a
    # non-IP alias to ever produce SCANNER_PTR_LABEL. No frozen snapshot has
    # ever produced one (0 IP-keyed targets with a non-IP alias across all
    # five), and this fixture's own kind='ip' target (no alias at all)
    # reproduces that exact shape.
    from darkhosts.stages.s4_takeover import _provenance

    seed_path = os.path.join(FIXTURE_RV22, "01_seed.json")
    prov = _provenance(seed_path)
    assert "SCANNER_PTR_LABEL" not in prov.values()
    # And the worked example this branch was supposedly written to catch in
    # fact lands in UNKNOWN today, for both paired names - exactly the
    # "docstring vs. reality" gap RV22 measured.
    assert prov.get("coppertruth.net") == "UNKNOWN"
    assert prov.get("mcp.bovo.com.tr") == "UNKNOWN"


# --- source-level guard --------------------------------------------------------

def test_derivations_opens_no_path_and_no_network():
    """Source-level guard mirroring D02/D03/D04/D05's: this module is pure
    SQL text plus connection-executing functions, no file I/O, no network
    primitives."""
    path = os.path.join(os.path.dirname(HERE), "analysis", "derivations.py")
    with open(path) as f:
        source = f.read()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            assert name != "open", "derivations.py must not open files"
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in ("socket", "httpx", "requests", "urllib", "subprocess")
        if isinstance(node, ast.ImportFrom):
            assert node.module not in ("socket", "httpx", "requests", "urllib", "subprocess")
