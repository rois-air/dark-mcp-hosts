"""T20 acceptance criteria: Shodan query hardening and pre-purchase sizing.

query_hardening.json is a committed, reproducible measurement (see
tests/fixtures/t20_reference/README.md for provenance and how to regenerate
it) of what the seed's leak signal actually is and why several tempting
query fields would each silently drop most of the population.
"""
import json
import os
import pathlib

import pytest

from darkhosts import config

REPO = pathlib.Path(__file__).resolve().parent.parent
_T20_REFERENCE_DIR = REPO / "tests" / "fixtures" / "t20_reference"


def _measurement():
    return json.load(open(_T20_REFERENCE_DIR / "query_hardening.json"))


def test_signal_is_a_cors_header_leak_not_a_literal_session_header():
    m = _measurement()
    # Only a small minority carry the header itself; the population is
    # selected by the CORS banner naming it, which is the whole point of
    # AC3's "CORS-header leak, not 'issued a session'" framing.
    assert m["literal_mcp_session_id_response_header"] == 67
    assert m["access_control_expose_headers_naming_session_id"] > m["literal_mcp_session_id_response_header"]
    assert m["access_control_allow_headers_naming_session_id"] > m["literal_mcp_session_id_response_header"]


def test_http_html_filter_is_a_no_op_on_this_export():
    # -http.html:"mcp-session-id" is cheap insurance, not the source of the
    # seed's cleanliness (Shodan has no header-scoped filter to exploit).
    m = _measurement()
    assert m["http_html_leaks_session_id"] == 0


def test_product_server_and_headers_hash_are_mostly_null():
    # These fields must never anchor a query - each silently drops most of
    # the population if used as a filter.
    m = _measurement()
    n = m["num_targets"]
    assert m["product_field_present"] / n == 0.0
    assert m["server_field_present"] / n < 0.35   # ~68% null
    assert m["headers_hash_field_present"] / n < 0.60   # ~41% null


def test_jsonrpc_keyword_is_not_even_a_superset_of_the_cors_signal():
    m = _measurement()
    assert m["jsonrpc_mentions_anywhere"] == 152
    # Not even a superset of the CORS-token population, let alone the whole seed.
    assert m["jsonrpc_mentions_anywhere"] < m["access_control_expose_headers_naming_session_id"]


def test_dropping_port_443_imports_the_honeypot_fleet():
    m = _measurement()
    # The TLS export itself already carries some honeypot-tagged records
    # (why drop_honeypots defaults on even here) - the non-TLS sibling is
    # overwhelmingly honeypots, which is what a query without port:443 would
    # import wholesale.
    assert m["honeypot_tagged_in_tls_export"] > 0
    rate = m["non_tls_sibling_honeypot_tagged"] / m["non_tls_sibling_sample_size"]
    assert rate > 0.9


def test_shodan_download_credit_cost_matches_the_real_seed_size():
    m = _measurement()
    assert config.shodan_download_credit_cost(m["num_targets"]) == 23


def test_findings_md_states_cors_header_leak_and_the_67_figure():
    # Migrated to the air doc set with the rest of T20; see test_findings_rewrite.
    air_docs = pathlib.Path(os.environ.get("AIR_DOCS_PATH", "/data/dev/air/docs"))
    if not (air_docs / "findings.md").is_file():
        pytest.skip(f"air doc set not at {air_docs} (set AIR_DOCS_PATH)")
    findings = (air_docs / "stages" / "1-seed.md").read_text()
    assert "CORS-header leak" in findings or "CORS header leak" in findings
    # Check EVERY "67" and require one of them to carry the right context, rather
    # than only the first. The doc has since grown other, unrelated 67s (T26's
    # "67 exact leaves in the current-cert sample"), and a first-match-only
    # search silently re-points this assertion at whichever one happens to come
    # first - failing on prose that has nothing to do with the claim.
    idxs = [i for i in range(len(findings)) if findings.startswith("67", i)]
    assert idxs, "FINDINGS.md must give the 67-record literal session-header figure"
    assert any(
        "mcp-session-id" in window and ("literal" in window or "actual" in window)
        for window in (findings[max(0, i - 300): i + 300].lower() for i in idxs)
    ), "no '67' in FINDINGS.md is presented as the literal mcp-session-id header count"
