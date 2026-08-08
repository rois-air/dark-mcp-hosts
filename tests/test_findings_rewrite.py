"""T21 acceptance criteria: FINDINGS.md re-derived against current data.

funnel.json (tests/fixtures/t21_reference/, see its README for provenance
and regeneration) is a committed snapshot of numbers derived from the real,
gitignored data/02_captures.jsonl plus the raw Shodan export - never
asserted here as an unchanging ground truth (both sources grow/rotate), only
checked for internal consistency, and cross-checked against what FINDINGS.md
actually claims.
"""
import json
import re
import pathlib

REPO = pathlib.Path(__file__).resolve().parent.parent
_T21_REFERENCE_DIR = REPO / "tests" / "fixtures" / "t21_reference"


def _funnel():
    return json.load(open(_T21_REFERENCE_DIR / "funnel.json"))


def _findings():
    return (REPO / "FINDINGS.md").read_text()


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
    assert re.search(r"Derived.*2026-08-\d\d", text), "no derivation date stamped"


def test_exposure_headline_precedes_takeover_headline():
    text = _findings()
    exposure_idx = text.lower().find("exposure")
    takeover_idx = text.lower().find("takeover")
    assert exposure_idx != -1 and takeover_idx != -1
    assert exposure_idx < takeover_idx, "takeover result must not lead the headline"


def test_darkness_claims_state_the_observation_window():
    text = _findings()
    assert "2026-07-03" in text and "2026-08-02" in text
    assert "30 day" in text or "~30" in text or "29 day" in text


def test_censys_citation_marked_secondhand():
    text = _findings()
    assert "Censys" in text
    idx = text.find("Censys")
    window = text[max(0, idx - 200): idx + 400].lower()
    assert "secondhand" in window or "second-hand" in window or "403" in window


def test_second_vantage_recovery_rate_marked_pending_not_fabricated():
    text = _findings()
    assert "T19" in text
    # Must not claim a fabricated recovery-rate percentage from a T19 that
    # has not run (prd.json: T19 passes=false at the time of this rewrite).
    assert "pending" in text.lower() or "not yet" in text.lower()


def test_no_forbidden_active_footprint_verbs_in_findings():
    text = _findings().lower()
    for verb in ("register this", "claim this", "purchase this", "provision this"):
        assert verb not in text
