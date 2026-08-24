"""RV24: vacancy and claimability as two independent axes over a stage-4
verdict row (`darkhosts/stages/s4_takeover.py`'s own `04_verdicts.json`
shape), instead of the one collapsed `takeoverable` boolean.

"Serves nothing" (vacancy) and "someone else could take the name"
(claimability) are separate questions with separate evidence. The clearest
case: 134 real rows resolve in DNS but carry a platform's own not-found
body (`resolving_tenant_slot_body_inconclusive`) - not live, even though
DNS says the name resolves, and a dark/live axis keyed only on DNS misses
every one of them.

This module reads what stage 4 already wrote (`resolution_status`,
`verdict.reason`, `verdict.platform`) and groups it; it re-derives no
DNS/HTTP judgement of its own. `platforms_db` is taken as a parameter,
never read from a file here (see `takeover_tier` below) - callers pass
whichever copy is appropriate to their run.

Pure: no socket, no file, no clock. Only stdlib `re`.
"""
import re

# --- vacancy axis --------------------------------------------------------

VACANT_NAME_ABSENT = "vacant_name_absent"
VACANT_DANGLING_RESOURCE = "vacant_dangling_resource"
VACANT_DEAD_RECORD = "vacant_dead_record"
VACANT_PLATFORM_NOT_FOUND = "vacant_platform_not_found"
OCCUPIED = "occupied"
UNKNOWN = "unknown"

VACANCY_STATES = (
    VACANT_NAME_ABSENT, VACANT_DANGLING_RESOURCE, VACANT_DEAD_RECORD,
    VACANT_PLATFORM_NOT_FOUND, OCCUPIED, UNKNOWN,
)

# RV25: the one-sentence definition of each vacancy state, read by the
# claimable-endpoints page's ladder so it can never describe a tier
# differently from the branches in vacancy_state() below that assign it.
VACANCY_PROSE = {
    VACANT_NAME_ABSENT:
        "the name itself doesn't resolve (NO_DNS) - there is no DNS record pointing anywhere",
    VACANT_DANGLING_RESOURCE:
        "the name resolves to a CNAME whose target no longer answers (DANGLING_CNAME) - "
        "the resource behind the name is gone, not the name itself",
    VACANT_DEAD_RECORD:
        "the name still resolves but nothing behind it accepts a connection "
        "(DEAD_A_RECORD) - registered and dark",
    VACANT_PLATFORM_NOT_FOUND:
        "the name resolves and something answers, but the platform's own not-found body "
        "confirmed no app is deployed to it - resolving, but nothing is served",
    OCCUPIED:
        "a resolving name answered coherently - an MCP handshake, or a body that is not "
        "the platform's not-found page - so nothing here is vacant",
    UNKNOWN:
        "the evidence on this row could not settle vacancy either way",
}

# The field that PROVES each vacant state - never the same evidence twice,
# because the two namespaces (DNS vs. an HTTP body) cannot be conflated.
VACANCY_EVIDENCE_FIELD = {
    VACANT_NAME_ABSENT: "resolution_status",
    VACANT_DANGLING_RESOURCE: "resolution_status",
    VACANT_DEAD_RECORD: "resolution_status",
    VACANT_PLATFORM_NOT_FOUND: "verdict.reason",
    OCCUPIED: None,
    UNKNOWN: None,
}

# Ported verbatim from darkhosts/stages/s4_takeover.py's own `REASONS` dict -
# the one-line prose behind every reason code this module branches on. Only
# the codes this module actually reads are ported; a code neither axis below
# ever inspects is not claimed to have prose here.
#
# The four dead_a_record_* codes are the ONLY reasons a real DEAD_A_RECORD-
# status row ever carries (they come from _stub_lookup, never from _judge) -
# omitting them left every real row in VACANT_DEAD_RECORD with reason_text=None.
REASON_PROSE = {
    "rdap_unregistered_domain":
        "the registrable domain is itself unregistered (RDAP 404) - purchasable outright",
    "resolving_name_occupied":
        "a resolving name answered coherently (a real app, or an MCP handshake) - no mechanism can claim an occupied slot",
    "resolving_mechanism_documented_false":
        "every mechanism that could apply to this resolving name is documented false in platforms.json",
    "resolving_fingerprint_mismatch":
        "the confirming GET returned 404 but not the platform's own not-found body - someone else's app, not a vacant slot",
    "resolving_tenant_slot_body_inconclusive":
        "the platform's not-found body cannot tell a claimed account from a free one for this platform (e.g. GitHub Pages)",
    "resolving_mechanism_confirmed":
        "the platform's own not-found body confirmed this exact name and a mechanism for it is documented true - takeoverable",
    "resolving_reclaim_undocumented":
        "the platform's not-found body confirmed this exact name, but nobody has documented whether a freed slot returns to the pool",
    "resolving_mechanism_unconfirmed":
        "the mechanism is undocumented (null), or true but unconfirmable from here - no fingerprint, the live GET is off, or the GET never landed",
    "dark_name_platform_match":
        "a dark (non-resolving) name's final CNAME target matches a known platform - takeoverable/confidence follow platforms.json's mechanism + confirmation fields",
    "provider_tenant_slot_unresearched":
        "the name sits under a provider-owned suffix with no platforms.json row - nobody has researched whether this provider's slots are claimable",
    "no_platform_match":
        "a dark name with no RDAP hit, no CNAME/platform match, and no provider suffix - nothing to go on",
    "dead_a_record_ip_literal":
        "the target's authority is a bare IP - there is no registrable domain to ask RDAP about",
    "dead_a_record_domain_registered":
        "the live-but-refusing-every-connection target's registrable domain is registered - a dead A record on a registered domain is not a takeover",
    "dead_a_record_contradiction_unregistered":
        "the target resolves to an A record while its registrable domain reads UNREGISTERED - self-contradictory, flagged rather than published",
    "dead_a_record_rdap_inconclusive":
        "the live-but-refusing-every-connection target's registrable domain could not be settled via RDAP (no service for its TLD, or the lookup failed)",
}

# s4_takeover.py's occupancy check (mcp_seen, or a coherent body without a
# platform match) runs and returns BEFORE any of these four reasons can be
# reached - so every row that carries one of them is proven NOT occupied by
# the code path itself, whether or not a body fetch ever ran:
# `resolving_tenant_slot_body_inconclusive` / `resolving_mechanism_confirmed` /
# `resolving_reclaim_undocumented` follow a body that matched this exact name
# (`both_match=True`); `resolving_mechanism_documented_false` follows the
# occupancy check failing to fire even when no body was fetched at all (every
# applicable mechanism was already a documented clean negative) - a different
# evidence shape, same guarantee of "not occupied".
_CONFIRMED_VACANT_REASONS = frozenset({
    "resolving_tenant_slot_body_inconclusive",
    "resolving_mechanism_confirmed",
    "resolving_reclaim_undocumented",
    "resolving_mechanism_documented_false",
})

# The only two reasons _judge ever returns on a positive occupancy finding:
# `resolving_name_occupied` (an mcp handshake or a coherent, non-matching
# body) and `resolving_fingerprint_mismatch` (the platform's OWN fingerprint
# didn't match, so the body belongs to somebody else's app). Every other
# reason reachable on a RESOLVES row - `resolving_mechanism_unconfirmed`
# ("unconfirmable from here"), `provider_tenant_slot_unresearched`, bare
# `no_platform_match` - is _judge saying it could not settle occupancy
# either way, never a second form of confirmation.
_CONFIRMED_OCCUPIED_REASONS = frozenset({
    "resolving_name_occupied",
    "resolving_fingerprint_mismatch",
})


def vacancy_state(row):
    """Which vacancy state ONE verdict row's own fields prove. Never a
    platforms.json lookup - the vacancy evidence (resolution_status,
    verdict.reason) already lives entirely on the row stage 4 wrote."""
    verdict = row.get("verdict") or {}
    if verdict.get("reason") is None:
        return UNKNOWN  # AC5: no reason code at all -> unknown, never a guess
    status = row.get("resolution_status")
    if status == "NO_DNS":
        return VACANT_NAME_ABSENT
    if status == "DANGLING_CNAME":
        return VACANT_DANGLING_RESOURCE
    if status == "DEAD_A_RECORD":
        # DASHBOARD.md's wide-dark set (NO_DNS/DANGLING_CNAME/DEAD_A_RECORD):
        # the name still resolves but nothing answers - registered, dark, and
        # never "answered coherently", so it cannot fall into OCCUPIED.
        return VACANT_DEAD_RECORD
    if verdict["reason"] in _CONFIRMED_VACANT_REASONS:
        return VACANT_PLATFORM_NOT_FOUND
    if verdict["reason"] in _CONFIRMED_OCCUPIED_REASONS:
        return OCCUPIED
    # Neither list: _judge itself left occupancy unsettled for this reason
    # (an unconfirmable mechanism, an unresearched provider suffix, or no
    # platform/RDAP/CNAME evidence at all) - asserting OCCUPIED here would be
    # the same "unconfirmed defaults to a confident tier" defect AC5 already
    # guards against for a missing reason code, just one step further in.
    return UNKNOWN


# --- claimability axis ----------------------------------------------------

CLAIM_BUY_DOMAIN = "claimable_domain_purchase"
CLAIM_CLAIMABLE = "claimable_platform_slot"
CLAIM_EXCLUDED_PROVIDER_ID = "excluded_provider_assigned_id"
CLAIM_DOCUMENTED_FALSE = "not_claimable_documented_false"
CLAIM_UNCONFIRMED = "unconfirmed"
CLAIM_NOT_APPLICABLE_OCCUPIED = "not_applicable_occupied"
CLAIM_UNKNOWN = "unknown"

CLAIMABILITY_TIERS = (
    CLAIM_BUY_DOMAIN, CLAIM_CLAIMABLE, CLAIM_EXCLUDED_PROVIDER_ID,
    CLAIM_DOCUMENTED_FALSE, CLAIM_UNCONFIRMED, CLAIM_NOT_APPLICABLE_OCCUPIED,
    CLAIM_UNKNOWN,
)

# RV25: the one-sentence definition of each claim mechanism/tier, read by
# the claimable-endpoints page so its per-mechanism sections can never
# describe a tier differently from takeover_tier() below, which assigns it.
CLAIM_TIER_PROSE = {
    CLAIM_BUY_DOMAIN:
        "the registrable domain itself is unregistered (RDAP 404) - purchasable outright, "
        "no platform mechanism involved",
    CLAIM_CLAIMABLE:
        "a documented platform mechanism - a claimable tenant slot or custom domain - "
        "applies, and nothing on this row unsettles it",
    CLAIM_EXCLUDED_PROVIDER_ID:
        "the name equals a provider-ASSIGNED identifier - re-registering the same "
        "resource under a different account yields a different id, so this exact name "
        "can never be re-claimed",
    CLAIM_DOCUMENTED_FALSE:
        "the platform's own claim_tenant_slot/claim_custom_domain fields are both "
        "documented false - nothing to claim by this mechanism",
    CLAIM_UNCONFIRMED:
        "a mechanism might apply, but nothing here confirms it - an undocumented field, "
        "an inconclusive body, or a dark-name platform match not yet resolved to a "
        "mechanism",
    CLAIM_NOT_APPLICABLE_OCCUPIED:
        "vacancy was never established - a resolving name answered coherently, so there "
        "is nothing to claim",
    CLAIM_UNKNOWN:
        "vacancy could not be settled from this row's own evidence, so no claim question "
        "can be answered yet",
}

# Reasons that leave the CLAIM question open even once vacancy is settled -
# a resolving name whose not-found body confirmed vacancy but whose
# reclaim/tenant-slot mechanism is undocumented or unconfirmable, or a dark
# name whose platform match has not been resolved to a mechanism at all.
_UNCONFIRMED_CLAIM_REASONS = frozenset({
    "resolving_tenant_slot_body_inconclusive",
    "resolving_reclaim_undocumented",
    "resolving_mechanism_unconfirmed",
    "dark_name_platform_match",
    "provider_tenant_slot_unresearched",
})


def _platform_entry(platform_name, platforms_db):
    if not platform_name or not platforms_db:
        return None
    for entry in platforms_db:
        if entry.get("platform") == platform_name:
            return entry
    return None


def takeover_tier(row, platforms_db):
    """Whether someone else could take this name, derived FRESH from
    `platforms_db`'s own claim_tenant_slot / claim_custom_domain /
    tenant_slot_exception_pattern fields on every call - never read off
    verdict.takeoverable, which was computed against whatever platforms_db
    stage 4 ran with at the time and goes stale the moment this file
    changes (exactly what proves the tier is derived, not hardcoded)."""
    verdict = row.get("verdict") or {}
    reason = verdict.get("reason")
    if reason is None:
        return CLAIM_UNKNOWN
    vacancy = vacancy_state(row)
    if vacancy == UNKNOWN:
        return CLAIM_UNKNOWN
    if vacancy == OCCUPIED:
        return CLAIM_NOT_APPLICABLE_OCCUPIED
    if reason == "rdap_unregistered_domain":
        return CLAIM_BUY_DOMAIN  # buy the whole registrable domain - no platform involved

    entry = _platform_entry(verdict.get("platform"), platforms_db)
    if entry is None:
        return CLAIM_UNKNOWN

    host = row.get("host")
    exception_pattern = entry.get("tenant_slot_exception_pattern")
    if exception_pattern and host and re.search(exception_pattern, host):
        # A name equal to a provider-ASSIGNED identifier (an ELB name-id, a
        # CloudFront distribution id, ...): re-registering the SAME resource
        # under your own account yields a DIFFERENT id, so this exact name
        # can never be re-claimed - excluded, not dropped (still returned
        # and still counted by takeover_tier_counts below).
        return CLAIM_EXCLUDED_PROVIDER_ID

    claim_tenant_slot = entry.get("claim_tenant_slot")
    claim_custom_domain = entry.get("claim_custom_domain")
    if claim_tenant_slot is False and claim_custom_domain is False:
        return CLAIM_DOCUMENTED_FALSE
    if claim_tenant_slot or claim_custom_domain:
        return CLAIM_UNCONFIRMED if reason in _UNCONFIRMED_CLAIM_REASONS else CLAIM_CLAIMABLE
    return CLAIM_UNCONFIRMED  # neither claim_* field documented at all


# --- combined, per-row and aggregate --------------------------------------

def classify_rows(rows, platforms_db):
    """Every row tagged with both axes - drops nothing, so every state/tier
    stays countable (AC1, AC4)."""
    out = []
    for row in rows:
        reason = (row.get("verdict") or {}).get("reason")
        out.append({
            "target_id": row.get("target_id"),
            "host": row.get("host"),
            "vacancy": vacancy_state(row),
            "claimability": takeover_tier(row, platforms_db),
            "reason": reason,
            "reason_text": REASON_PROSE.get(reason),
        })
    return out


def vacancy_counts(classified_rows):
    counts = {state: 0 for state in VACANCY_STATES}
    for r in classified_rows:
        counts[r["vacancy"]] += 1
    return counts


def takeover_tier_counts(classified_rows):
    counts = {tier: 0 for tier in CLAIMABILITY_TIERS}
    for r in classified_rows:
        counts[r["claimability"]] += 1
    return counts
