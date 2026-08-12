"""T21 acceptance criteria: the census findings re-derived against current data.

The findings document itself now lives in the air research repository (this repo's
FINDINGS.md is a pointer - host-level census results do not travel with the code),
so the prose assertions below read it from AIR_DOCS_PATH and SKIP when that tree
is absent. Same posture as MCP_SCANNER_PATH: an optional sibling checkout, never a
network call, never a hard dependency for `pytest` to pass here.

funnel.json (tests/fixtures/t21_reference/, see its README for provenance
and regeneration) is a committed snapshot of numbers derived from the real,
gitignored data/02_captures.jsonl plus the raw Shodan export - never
asserted here as an unchanging ground truth (both sources grow/rotate), only
checked for internal consistency, and cross-checked against what FINDINGS.md
actually claims.
"""
import json
import os
import re
import pathlib

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
_T21_REFERENCE_DIR = REPO / "tests" / "fixtures" / "t21_reference"
AIR_DOCS = pathlib.Path(os.environ.get("AIR_DOCS_PATH", "/data/dev/air/docs"))


def _funnel():
    return json.load(open(_T21_REFERENCE_DIR / "funnel.json"))


def _air(*relative):
    """Concatenated text of the migrated findings docs, or skip if absent."""
    # Skip on "doc set not at this path" (findings.md is its landmark); once it IS
    # there, a missing individual document is a failure, not a skip.
    if not (AIR_DOCS / "findings.md").is_file():
        pytest.skip(f"air doc set not at {AIR_DOCS} (set AIR_DOCS_PATH)")
    out = []
    for rel in relative:
        f = AIR_DOCS / rel
        assert f.is_file(), f"migrated doc missing: {f}"
        out.append(f.read_text())
    return "\n".join(out)


def _findings():
    """Every document the old FINDINGS.md content was migrated into."""
    return _air("findings.md", "README.md", "stages/1-seed.md",
                "stages/2-probe-and-classify.md", "stages/3-takeover.md",
                "stages/4-results.md")


def test_funnel_histograms_sum_to_the_target_count():
    f = _funnel()
    total = f["num_targets_target_id_keyed"]
    assert sum(f["mcp_state_histogram"].values()) == total
    assert sum(f["liveness_histogram"].values()) == total
    assert sum(f["resolution_status_histogram"].values()) == total


def test_seed_name_kind_sums_to_seed_record_count():
    f = _funnel()
    assert sum(f["seed"]["cert_name_kind"].values()) == f["seed"]["total_seed_records"]


def test_named_paas_suffixes_are_absent_from_the_seed():
    # The specific consumer-PaaS blind spot T16/T21 measure - the seven
    # tenant-URL suffixes, not the broader adapters.PAAS_SUFFIXES list.
    f = _funnel()
    assert f["seed"]["named_paas_suffix_hits"] == 0


def test_contamination_record_is_excluded_from_the_clean_takeover_count():
    f = _funnel()
    tv = f["takeover_verdicts"]
    assert tv["flagged_contamination"] >= 1
    assert tv["takeoverable_clean"] == sum(tv["clean_takeoverable_platforms"].values())


def test_funnel_json_carries_no_hostname_or_ip_strings():
    # Disclosure material belongs in FINDINGS.md, never baked into a
    # committed, reusable test fixture - see t21_reference/README.md.
    raw = json.dumps(_funnel())
    assert "cloudapp.azure.com" not in raw
    assert "203.0.113.20" not in raw
    assert ".example" not in raw


def test_findings_states_its_derivation_date_and_capture_count():
    text = _findings()
    f = _funnel()
    count = f["derived_at_capture_line_count"]
    assert str(count) in text or f"{count:,}" in text
    # The doc set stamps runs rather than a single "Derived:" line - the
    # guarantee is unchanged: a date, and the capture count it was taken at.
    assert "Run stamp" in text, "no run stamp in the migrated docs"
    assert re.search(r"2026-08-\d\d", text), "no derivation date stamped"


def test_exposure_headline_precedes_takeover_headline():
    text = _air("findings.md")
    exposure_idx = text.lower().find("exposure")
    takeover_idx = text.lower().find("takeover")
    assert exposure_idx != -1 and takeover_idx != -1
    assert exposure_idx < takeover_idx, "takeover result must not lead the headline"


def test_darkness_claims_state_the_observation_window():
    text = _findings()
    assert "2026-07-03" in text and "2026-08-02" in text
    assert "30 day" in text or "~30" in text or "29 day" in text


def test_censys_citation_marked_secondhand():
    # Anchored on the reported figures, which are the thing that must never be
    # restated as verified: the source page 403s automated fetches, so every
    # citation of them has to carry the caveat. Innocent mentions of Censys as a
    # data source are not citations and are not checked.
    text = _air("stages/1-seed.md")
    figures = [m for m in re.finditer(r"12,520|21,000", text)]
    assert figures, "no Censys census figures found in the migrated seed doc"
    for m in figures:
        window = text[max(0, m.start() - 400): m.start() + 500].lower()
        assert ("secondhand" in window or "second-hand" in window
                or "403" in window), (
            f"unqualified Censys figure at offset {m.start()}: "
            f"{text[m.start() - 80: m.start() + 80]!r}")


def test_second_vantage_recovery_rate_marked_pending_not_fabricated():
    text = _findings()
    assert "T19" in text
    # Must not claim a fabricated recovery-rate percentage from a T19 that
    # has not run (prd.json: T19 passes=false at the time of this rewrite).
    assert "pending" in text.lower() or "not yet" in text.lower()


def test_no_forbidden_active_footprint_verbs_in_findings():
    # The guarantee: the docs never describe acquiring a resource. Matched on
    # verb + resource noun, not on a bare "claim this" substring, which fires on
    # ordinary English ("not a claim this data supports").
    text = _findings().lower()
    forbidden = re.compile(
        r"\b(register|claim|purchase|provision|buy)(?:ed|ing|s)?\s+"
        r"(?:this|that|the|a|an)\s+"
        r"(domain|bucket|app|name|record|resource|subdomain|label)\b")
    hits = [m.group(0) for m in forbidden.finditer(text)]
    assert not hits, f"docs describe acquiring a resource: {hits}"
