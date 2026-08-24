"""RV24: vacancy and claimability as two independent axes.

Fixture rows/platforms_db below are SYNTHETIC, written fresh for this story
(never copied out of runs/ or snapshots/, which this repo has no network
path to and must never commit third-party hostnames from). Every hostname
ends in `.example`/`.exampleslots.example` - RFC 2606 reserved, so
`test_fixture_hostnames_are_rfc2606_placeholders` can assert none of it is
a real name by construction, the same guard shape
`test_no_real_contact_address_anywhere_in_the_tree` already uses for
addresses.
"""
import ast
import copy
import pathlib
import re

from analysis import claim_axes

MODULE_PATH = pathlib.Path(claim_axes.__file__)

PLATFORMS_DB = [
    {
        "platform": "ExampleHost",
        "claim_tenant_slot": False,
        "claim_custom_domain": False,
        "tenant_slot_exception_pattern": None,
    },
    {
        "platform": "ExampleSlots",
        "claim_tenant_slot": True,
        "claim_custom_domain": True,
        "tenant_slot_exception_pattern": r"^res-[0-9a-f]{6}\.exampleslots\.example$",
    },
]


def _verdict(**kw):
    base = {"takeoverable": False, "method": "NONE", "platform": None,
            "confidence": "low", "review": False}
    base.update(kw)
    return base


def _row(target_id, host, resolution_status, verdict):
    return {
        "target_id": target_id, "host": host,
        "resolution_status": resolution_status, "rdap_status": "NOT_APPLICABLE",
        "judged_host": host, "provenance": "UNKNOWN",
        "checked_at": "2026-08-24T00:00:00+00:00", "verdict": verdict,
    }


ROWS = [
    _row("dark1.example:443", "dark1.example", "NO_DNS",
         _verdict(reason="no_platform_match")),
    _row("buyable1.example:443", "buyable1.example", "NO_DNS",
         _verdict(takeoverable=True, method="RDAP_UNREGISTERED",
                   confidence="high", reason="rdap_unregistered_domain")),
    _row("dangling1.example:443", "dangling1.example", "DANGLING_CNAME",
         _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                   reason="dark_name_platform_match")),
    _row("dangling2.example:443", "dangling2.example", "DANGLING_CNAME",
         _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                   reason="dark_name_platform_match")),
    _row("occupied1.example:443", "occupied1.example", "RESOLVES",
         _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                   confidence="high", reason="resolving_name_occupied")),
    _row("notfound1.example:443", "notfound1.example", "RESOLVES",
         _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleSlots",
                   confidence="high", review=True,
                   reason="resolving_tenant_slot_body_inconclusive")),
    _row("claimable1.example:443", "claimable1.example", "RESOLVES",
         _verdict(takeoverable=True, method="PROVIDER_FINGERPRINT",
                   platform="ExampleSlots", confidence="high",
                   reason="resolving_mechanism_confirmed")),
    _row("res-abc123.exampleslots.example:443", "res-abc123.exampleslots.example", "RESOLVES",
         _verdict(takeoverable=True, method="PROVIDER_FINGERPRINT",
                   platform="ExampleSlots", confidence="high",
                   reason="resolving_mechanism_confirmed")),
    _row("docfalse1.example:443", "docfalse1.example", "RESOLVES",
         _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleHost",
                   confidence="low", reason="resolving_mechanism_documented_false")),
    _row("dead1.example:443", "dead1.example", "DEAD_A_RECORD",
         _verdict(reason="no_platform_match")),
    _row("unknown1.example:443", None, "DEAD_A_RECORD",
         {"takeoverable": False, "method": "NONE", "platform": None,
          "confidence": "high", "review": False}),  # no "reason" key at all
    _row("dead2.example:443", "dead2.example", "DEAD_A_RECORD",
         _verdict(reason="dead_a_record_domain_registered")),
    _row("unconfirmed1.example:443", "unconfirmed1.example", "RESOLVES",
         _verdict(method="PROVIDER_FINGERPRINT", platform="ExampleSlots",
                   confidence="low", review=True,
                   reason="resolving_mechanism_unconfirmed")),
    _row("noplatform1.example:443", "noplatform1.example", "RESOLVES",
         _verdict(reason="no_platform_match")),
    _row("unresearched1.example:443", "unresearched1.example", "RESOLVES",
         _verdict(confidence="low", review=True,
                   reason="provider_tenant_slot_unresearched")),
]


def test_vacancy_states_partition_the_fixture_exactly():
    classified = claim_axes.classify_rows(ROWS, PLATFORMS_DB)
    counts = claim_axes.vacancy_counts(classified)
    assert sum(counts.values()) == len(ROWS) == 15
    assert counts == {
        claim_axes.VACANT_NAME_ABSENT: 2,
        claim_axes.VACANT_DANGLING_RESOURCE: 2,
        claim_axes.VACANT_DEAD_RECORD: 2,
        claim_axes.VACANT_PLATFORM_NOT_FOUND: 4,
        claim_axes.OCCUPIED: 1,
        claim_axes.UNKNOWN: 4,
    }


def test_resolving_mechanism_documented_false_is_vacant_not_occupied():
    # Sibling case to the 134-row one above: s4_takeover.py's occupancy check
    # runs and returns BEFORE this reason can be reached at all, so a row
    # carrying it is proven not-occupied by the code path itself even when no
    # body was ever fetched to confirm it (see the comment on
    # `_CONFIRMED_VACANT_REASONS`).
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    assert classified["docfalse1.example:443"]["vacancy"] == claim_axes.VACANT_PLATFORM_NOT_FOUND
    assert classified["docfalse1.example:443"]["claimability"] == claim_axes.CLAIM_DOCUMENTED_FALSE


def test_dead_a_record_is_vacant_not_occupied():
    # DASHBOARD.md's wide-dark set (NO_DNS/DANGLING_CNAME/DEAD_A_RECORD): a
    # name that still resolves but answers nothing is dark, never "answered
    # coherently" - it must never land on OCCUPIED just because it has some
    # reason code the vacancy branches don't otherwise recognise.
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    assert classified["dead1.example:443"]["vacancy"] == claim_axes.VACANT_DEAD_RECORD


def test_dead_a_record_reason_variant_gets_its_own_reason_text():
    # RV24 VERIFIED_FAIL: dead_a_record_domain_registered is one of the four
    # codes _stub_lookup (never _judge) attaches to a real DEAD_A_RECORD row,
    # and REASON_PROSE previously ported none of them - every real row in
    # this tier rendered with no explanation at all.
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    row = classified["dead2.example:443"]
    assert row["vacancy"] == claim_axes.VACANT_DEAD_RECORD
    assert row["reason_text"] == claim_axes.REASON_PROSE["dead_a_record_domain_registered"]
    assert row["reason_text"] is not None


def test_unconfirmable_resolving_reasons_are_unknown_not_occupied():
    # resolving_mechanism_unconfirmed / provider_tenant_slot_unresearched /
    # bare no_platform_match on a RESOLVES row are all _judge saying it could
    # NOT settle occupancy - only resolving_name_occupied and
    # resolving_fingerprint_mismatch are genuine positive occupancy evidence.
    # Falling through to OCCUPIED would assert a confident tier from an
    # explicitly unconfirmed case.
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    for target_id in ("unconfirmed1.example:443", "noplatform1.example:443",
                       "unresearched1.example:443"):
        assert classified[target_id]["vacancy"] == claim_axes.UNKNOWN
        assert classified[target_id]["claimability"] == claim_axes.CLAIM_UNKNOWN


def test_resolving_platform_not_found_body_is_vacant_not_live():
    # The 134-row real-world population this story exists for: a name that
    # RESOLVES but whose verdict reason is the platform-not-found one must
    # be vacant, never folded into "occupied"/live.
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    body_not_found_rows = [
        "notfound1.example:443", "claimable1.example:443",
        "res-abc123.exampleslots.example:443",
    ]
    assert len(body_not_found_rows) == 3
    for target_id in body_not_found_rows:
        assert classified[target_id]["vacancy"] == claim_axes.VACANT_PLATFORM_NOT_FOUND
    assert classified["occupied1.example:443"]["vacancy"] == claim_axes.OCCUPIED


# --- RV25: every ladder tier has its own single-source-of-truth prose -----

def test_every_vacancy_state_has_ladder_prose():
    assert set(claim_axes.VACANCY_PROSE) == set(claim_axes.VACANCY_STATES)


def test_every_claim_tier_has_ladder_prose():
    assert set(claim_axes.CLAIM_TIER_PROSE) == set(claim_axes.CLAIMABILITY_TIERS)


def test_claim_tenant_slot_flip_changes_every_row_on_that_platform():
    before = {r["target_id"]: r["claimability"]
              for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)
              if r["target_id"] in ("dangling1.example:443", "dangling2.example:443")}
    assert before == {
        "dangling1.example:443": claim_axes.CLAIM_DOCUMENTED_FALSE,
        "dangling2.example:443": claim_axes.CLAIM_DOCUMENTED_FALSE,
    }

    flipped_db = copy.deepcopy(PLATFORMS_DB)
    for entry in flipped_db:
        if entry["platform"] == "ExampleHost":
            entry["claim_tenant_slot"] = True

    after = {r["target_id"]: r["claimability"]
             for r in claim_axes.classify_rows(ROWS, flipped_db)
             if r["target_id"] in ("dangling1.example:443", "dangling2.example:443")}
    assert all(tier != claim_axes.CLAIM_DOCUMENTED_FALSE for tier in after.values())
    assert before != after


def test_provider_assigned_identifier_is_excluded_but_still_counted():
    classified = claim_axes.classify_rows(ROWS, PLATFORMS_DB)
    row = next(r for r in classified if r["target_id"] == "res-abc123.exampleslots.example:443")
    assert row["claimability"] == claim_axes.CLAIM_EXCLUDED_PROVIDER_ID

    counts = claim_axes.takeover_tier_counts(classified)
    assert counts[claim_axes.CLAIM_EXCLUDED_PROVIDER_ID] == 1
    assert sum(counts.values()) == len(ROWS)  # excluded row is counted, never dropped


def test_no_reason_code_is_unknown_on_both_axes_not_a_default_tier():
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    row = classified["unknown1.example:443"]
    assert row["vacancy"] == claim_axes.UNKNOWN
    assert row["claimability"] == claim_axes.CLAIM_UNKNOWN
    assert row["reason_text"] is None


def test_claimable_platform_slot_and_buy_domain_and_documented_false_tiers():
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    assert classified["buyable1.example:443"]["claimability"] == claim_axes.CLAIM_BUY_DOMAIN
    assert classified["claimable1.example:443"]["claimability"] == claim_axes.CLAIM_CLAIMABLE
    assert classified["notfound1.example:443"]["claimability"] == claim_axes.CLAIM_UNCONFIRMED
    assert classified["occupied1.example:443"]["claimability"] == claim_axes.CLAIM_NOT_APPLICABLE_OCCUPIED
    assert classified["dark1.example:443"]["claimability"] == claim_axes.CLAIM_UNKNOWN


def test_reason_text_is_ported_prose_not_written_fresh_per_tier():
    classified = {r["target_id"]: r for r in claim_axes.classify_rows(ROWS, PLATFORMS_DB)}
    assert classified["notfound1.example:443"]["reason_text"] == (
        claim_axes.REASON_PROSE["resolving_tenant_slot_body_inconclusive"])
    assert "GitHub Pages" in claim_axes.REASON_PROSE["resolving_tenant_slot_body_inconclusive"]


# --- AC6: no socket, no file, no clock ------------------------------------

_BANNED_IMPORTS = {
    "socket", "httpx", "requests", "urllib.request", "http.client",
    "dns", "asyncio", "subprocess", "datetime", "time", "os",
}


def test_module_imports_nothing_that_opens_a_socket_a_file_or_a_clock():
    tree = ast.parse(MODULE_PATH.read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    offenders = imported & _BANNED_IMPORTS
    assert not offenders, f"{MODULE_PATH} imports banned module(s): {offenders}"
    assert imported == {"re"}


# --- AC7: fixture hostnames are all RFC 2606 placeholders -----------------
#
# Scoped to the actual fixture DATA this story added (ROWS' host/target_id
# fields, PLATFORMS_DB's exception-pattern domain), never a blind regex over
# the whole file's source text - that would also flag code identifiers like
# `ast.parse`/`http.client` as if they were hostnames.

_ALLOWED_PLACEHOLDER_TLDS = {"example", "test", "invalid", "localhost"}


def _fixture_hostnames():
    hosts = []
    for row in ROWS:
        hosts.append(row["target_id"].rsplit(":", 1)[0])
        if row["host"]:
            hosts.append(row["host"])
    for entry in PLATFORMS_DB:
        pattern = entry.get("tenant_slot_exception_pattern")
        if pattern:
            domain = re.sub(r"^\^.*?\\\.", "", pattern).rstrip("$").replace("\\.", ".")
            hosts.append(domain)
    return hosts


def test_fixture_hostnames_are_rfc2606_placeholders():
    bad = [h for h in _fixture_hostnames() if h.rsplit(".", 1)[-1].lower() not in _ALLOWED_PLACEHOLDER_TLDS]
    assert not bad, f"fixture hostname(s) not an RFC 2606 placeholder: {bad}"
