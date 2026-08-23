import filecmp

from darkhosts import config
from darkhosts.stages import s3_classify
from darkhosts.util_io import append_jsonl, read_stage

DNS_OK = {"status": "OK", "a": ["1.2.3.4"], "aaaa": [], "cname_chain": []}
DNS_NXDOMAIN = {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}
DNS_NO_RECORDS = {"status": "NO_RECORDS", "a": [], "aaaa": [], "cname_chain": []}
DNS_TIMEOUT = {"status": "TIMEOUT", "a": [], "aaaa": [], "cname_chain": []}
DNS_DANGLING = {
    "status": "NXDOMAIN", "a": [], "aaaa": [],
    "cname_chain": ["ghost.s3.amazonaws.com"],
}


def _capture(ip, port, host, path=None, method=None, layer_reached="dns",
             dns=None, http_status=None, tier=None, headers=None, body_snippet=""):
    return {
        "ip": ip, "port": port, "host": host, "path": path, "method": method,
        "layer_reached": layer_reached, "dns": dns or DNS_OK,
        "http_status": http_status, "headers": headers or {}, "body_snippet": body_snippet,
        "tier": tier, "error": None, "observed_at": "2026-01-01T00:00:00+00:00",
    }


def _write_captures(path, captures):
    for c in captures:
        append_jsonl(str(path), c)


def _target(records, host):
    return next(r for r in records if r["host"] == host)


def test_high_tier_capture_is_alive_mcp(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=406, tier="high"),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    assert _target(records, "mcp.example.com")["resolution_status"] == "ALIVE_MCP"


def test_target_id_is_synthesized_as_host_port(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=406, tier="high"),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "mcp.example.com")
    assert rec["target_id"] == "mcp.example.com:443"
    assert rec["port"] == 443


def test_new_style_capture_with_target_id_is_grouped_by_it(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    c = _capture("1.2.3.4", 443, "named.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=406, tier="high")
    c["target_id"] = "named.example.com:443"
    _write_captures(in_path, [c])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "named.example.com")
    assert rec["target_id"] == "named.example.com:443"
    assert rec["resolution_status"] == "ALIVE_MCP"


def test_every_host_nxdomain_is_no_dns_and_dark(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("2.2.2.2", 443, "a.example.com", dns=DNS_NXDOMAIN),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "a.example.com")["resolution_status"]
    assert status == "NO_DNS"
    assert status in s3_classify.DARK_STATUSES


def test_dangling_cname_final_target_unresolved(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("3.3.3.3", 443, "old.example.com", dns=DNS_DANGLING),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "old.example.com")["resolution_status"]
    assert status == "DANGLING_CNAME"
    assert status in s3_classify.DARK_STATUSES


def test_http_answer_without_mcp_tier_is_alive_not_mcp(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("4.4.4.4", 443, "web.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=200, tier=None),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "web.example.com")["resolution_status"]
    assert status == "ALIVE_NOT_MCP"
    assert status not in s3_classify.DARK_STATUSES


def test_servfail_timeout_only_is_inconclusive_and_excluded(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("5.5.5.5", 443, "flaky.example.com", dns=DNS_TIMEOUT),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "flaky.example.com")["resolution_status"]
    assert status == "INCONCLUSIVE"
    assert status not in s3_classify.DARK_STATUSES


def test_dead_a_record_when_dns_ok_but_every_connection_failed(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("6.6.6.6", 443, "dead.example.com", "/mcp", "GET",
                  layer_reached="tcp", dns=DNS_OK),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "dead.example.com")["resolution_status"]
    assert status == "DEAD_A_RECORD"
    assert status in s3_classify.DARK_STATUSES


def test_bad_cert_http_is_alive_and_flagged(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    c = _capture("7.7.7.7", 443, "expired.example.com", "/mcp", "GET",
                 layer_reached="http", http_status=200, tier=None)
    c["cert_valid"] = False
    _write_captures(in_path, [c])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "expired.example.com")
    assert rec["resolution_status"] == "ALIVE_NOT_MCP"
    assert rec["resolution_status"] not in s3_classify.DARK_STATUSES
    assert rec["evidence"]["cert_valid"] is False


def test_tls_layer_reached_is_alive_not_dark(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    c = _capture("8.8.8.8", 443, "badtls.example.com", "/mcp", "GET",
                 layer_reached="tls", dns=DNS_OK)
    c["cert_valid"] = False
    _write_captures(in_path, [c])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "badtls.example.com")["resolution_status"]
    assert status == "ALIVE_NOT_MCP"
    assert status not in s3_classify.DARK_STATUSES


def test_liveness_and_mcp_state_are_both_emitted(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=406, tier="high",
                  headers={"mcp-session-id": "abc"},
                  body_snippet='{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"x"}}}'),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "mcp.example.com")
    assert rec["resolution_status"] == "ALIVE_MCP"
    assert rec["liveness"] == "HTTP_OK"
    assert rec["mcp_state"] == "MCP_OPEN"


def test_extra_registry_path_capture_does_not_flip_mcp_state(tmp_path):
    # T33: probing every registry-supplied path (instead of stopping at the
    # first high-tier hit) adds captures but must never change the target's
    # aggregate mcp_state - a handshake capture already wins MCP_OPEN under
    # the first-match ordering regardless of what else is on record.
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp/preflight", "POST",
                  layer_reached="http", http_status=406, tier="high",
                  headers={"mcp-session-id": "abc"},
                  body_snippet='{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"x"}}}'),
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp", "POST",
                  layer_reached="http", http_status=404, tier=None,
                  body_snippet="not found"),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "mcp.example.com")
    assert rec["resolution_status"] == "ALIVE_MCP"
    assert rec["mcp_state"] == "MCP_OPEN"


def test_handshake_version_below_the_offer_is_recorded_as_the_servers_ceiling(tmp_path):
    """A reply lower than what we offered is the whole point of offering the
    newest: it is the server's own latest supported revision, not an artifact of
    the probe. Recorded with its source and the offer it was measured against."""
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "old.example.com", "/mcp", "POST",
                  layer_reached="http", http_status=200, tier="high",
                  body_snippet='data: {"jsonrpc":"2.0","id":1,"result":'
                               '{"protocolVersion":"2024-11-05","serverInfo":{"name":"x"}}}'),
    ])

    rec = _target(s3_classify.run(input_path=str(in_path),
                                   output_path=str(tmp_path / "03.json")),
                   "old.example.com")
    assert rec["protocol_version"] == "2024-11-05"
    assert rec["protocol_version_source"] == "handshake"
    assert rec["protocol_version_offered"] == config.MCP_OFFER_VERSION
    assert rec["protocol_version"] < rec["protocol_version_offered"]  # a real fallback


def test_unprompted_protocol_version_response_header_is_a_weaker_source(tmp_path):
    """No handshake, but the server advertises a revision in a response header:
    exact and free, yet not a negotiated answer - so it is labelled differently."""
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("2.2.2.2", 443, "hdr.example.com", "/mcp", "POST",
                  layer_reached="http", http_status=400,
                  headers={"mcp-protocol-version": "2025-06-18"}, body_snippet=""),
    ])

    rec = _target(s3_classify.run(input_path=str(in_path),
                                   output_path=str(tmp_path / "03.json")),
                   "hdr.example.com")
    assert rec["protocol_version"] == "2025-06-18"
    assert rec["protocol_version_source"] == "response_header"


def test_rfc9728_auth_challenge_without_jsonrpc_body_is_auth_protected(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("9.9.9.9", 443, "h", "/mcp", "GET", layer_reached="http", http_status=401,
                  headers={"www-authenticate": 'Bearer realm="phoenix-mcp", '
                                                'resource_metadata="https://h/.well-known/oauth-protected-resource"'},
                  body_snippet=""),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "h")
    assert rec["mcp_state"] == "MCP_AUTH_PROTECTED"
    assert rec["oauth_resource_metadata"] == "https://h/.well-known/oauth-protected-resource"
    assert rec["oauth_implied_host"] == "h"
    assert rec["oauth_implied_path"] == "/"


def test_rfc9728_suffix_implies_endpoint_path(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("9.9.9.10", 443, "h2", "/mcp", "GET", layer_reached="http", http_status=401,
                  headers={"www-authenticate": 'Bearer resource_metadata='
                                                '"https://h2/.well-known/oauth-protected-resource/api/mcp"'}),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "h2")
    assert rec["oauth_implied_path"] == "/api/mcp"


def test_zero_length_response_contributes_no_evidence(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("2.2.2.20", 443, "h3", "/mcp", "POST", layer_reached="http", http_status=200,
                  headers={"content-length": "0"}, body_snippet=""),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "h3")
    assert rec["mcp_state"] == "NOT_MCP_UNVERIFIED"


def test_cors_only_with_no_endpoint_proof_is_present_unreached(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("3.3.3.30", 443, "h4", "/a", "GET", layer_reached="http", http_status=404,
                  headers={"access-control-expose-headers": "mcp-session-id"}),
        _capture("3.3.3.30", 443, "h4", "/b", "GET", layer_reached="http", http_status=404,
                  headers={"access-control-expose-headers": "mcp-session-id"}),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "h4")
    assert rec["mcp_state"] == "MCP_PRESENT_UNREACHED"
    assert rec["cors_scope"] == "global"


def test_tcp_only_failure_liveness_never_conflated_with_mcp_state(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("6.6.6.60", 443, "dead2.example.com", "/mcp", "GET",
                  layer_reached="tcp", dns=DNS_OK),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "dead2.example.com")
    assert rec["liveness"] == "DEAD_A_RECORD"
    assert rec["mcp_state"] == "UNREACHABLE"


def test_ephemeral_tunnel_hostname_still_classifies_normally(tmp_path):
    # A rotating tunnel hostname going NXDOMAIN is still recorded as dark here
    # (DNS is DNS) - it's stage 4's takeover-verdict lane that must never act
    # on it, not stage 3's classification.
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.9", 443, "abcd.trycloudflare.com", dns=DNS_NXDOMAIN),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "abcd.trycloudflare.com")
    assert rec["resolution_status"] == "NO_DNS"


def test_modern_400_unsupported_protocol_version_is_mcp_positive(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    modern = _capture("1.2.3.40", 443, "modern.example.com", "/mcp", "MODERN",
                       layer_reached="http", http_status=400,
                       headers={"content-type": "application/json"},
                       body_snippet='{"jsonrpc":"2.0","id":1,"error":{"code":-32022,'
                                    '"message":"Unsupported protocol version",'
                                    '"data":{"supported":["2025-11-25"]}}}')
    # s2_probe stashes the server's supported-version list on the capture at
    # probe time (parsed once from the same payload) - mirror that here.
    modern["supported_versions"] = ["2025-11-25"]
    _write_captures(in_path, [modern])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "modern.example.com")
    assert rec["mcp_state"] in s3_classify.MCP_POSITIVE_STATES
    assert rec["modern_supported_versions"] == ["2025-11-25"]


def test_modern_404_unimplemented_method_is_mcp_positive_not_a_path_miss(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.2.3.41", 443, "modern2.example.com", "/mcp", "MODERN",
                  layer_reached="http", http_status=404,
                  headers={"content-type": "application/json"},
                  body_snippet='{"jsonrpc":"2.0","id":1,"error":{"code":-32601,'
                               '"message":"Method not found"}}'),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "modern2.example.com")
    assert rec["mcp_state"] in s3_classify.MCP_POSITIVE_STATES


def test_legacy_post_with_same_error_code_is_not_reinterpreted():
    # The SAME code/status pair on a legacy POST (method != MODERN) predates
    # the 2026-07-28 revision and must not be reinterpreted as modern-era
    # evidence - that would silently redefine existing golden-fixture targets.
    legacy = _capture("1.2.3.42", 443, "legacy.example.com", "/mcp", "POST",
                       layer_reached="http", http_status=404,
                       headers={"content-type": "application/json"},
                       body_snippet='{"jsonrpc":"2.0","id":1,"error":{"code":-32601,'
                                    '"message":"Method not found"}}')
    assert "MODERN_ERROR" not in s3_classify.capture_evidence(legacy)


# ---- T18: the modern-era server/discover SUCCESS shape ------------------
#
# The literal 200 body a live 2026-07-28 server returns to the probe's
# server/discover (python-sdk v2 / mcp 2.0.0, testbed
# mcp-research/experiments/mcp-fingerprints/testmcp-2026). Before this shape was
# taught to the classifier it graded as MCP_ENDPOINT_PROBE_FAILED with no
# version and no attribution: HANDSHAKE looks for `serverInfo`/`protocolVersion`
# at the top of `result`, and in this revision serverInfo moved under
# `result._meta` and the version field is `supportedVersions`, plural.
MODERN_DISCOVER_200 = (
    '{"jsonrpc":"2.0","id":1,"result":{"cacheScope":"private",'
    '"capabilities":{"tools":{}},"resultType":"complete",'
    '"supportedVersions":["2026-07-28"],"ttlMs":0,'
    '"_meta":{"io.modelcontextprotocol/serverInfo":'
    '{"name":"graveyard-testbed-2026","version":""}}}}')


def test_modern_discover_success_is_mcp_open_with_version_and_attribution(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    discover = _capture("1.2.3.43", 443, "modern3.example.com", "/mcp", "MODERN",
                         layer_reached="http", http_status=200,
                         headers={"content-type": "application/json"},
                         body_snippet=MODERN_DISCOVER_200)
    discover["supported_versions"] = ["2026-07-28"]
    _write_captures(in_path, [discover])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "modern3.example.com")
    # an unauthenticated server/discover success IS an open, callable MCP
    # server - no new state, MCP_OPEN already means exactly that
    assert rec["mcp_state"] == "MCP_OPEN"
    assert rec["protocol_version"] == "2026-07-28"
    # highest-confidence source, and the only one with no ceiling/floor caveat:
    # the list is the server's declared capability, not a negotiated value
    assert rec["protocol_version_source"] == "discover"
    assert rec["modern_supported_versions"] == ["2026-07-28"]
    # the server telling us its own name beats any header fingerprint; the
    # empty version string is dropped rather than appended
    assert rec["framework"] == "graveyard-testbed-2026"


def test_modern_discover_evidence_tag_and_endpoint_proof():
    discover = _capture("1.2.3.43", 443, "modern3.example.com", "/mcp", "MODERN",
                         layer_reached="http", http_status=200,
                         headers={"content-type": "application/json"},
                         body_snippet=MODERN_DISCOVER_200)
    ev = s3_classify.capture_evidence(discover)
    assert "MODERN_DISCOVER" in ev
    assert s3_classify.endpoint_proof(ev)


def test_modern_discover_supported_versions_readable_from_the_body_alone(tmp_path):
    """No `supported_versions` side-channel field on the capture - the list is
    still recovered from result.supportedVersions in the body."""
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.2.3.44", 443, "modern4.example.com", "/mcp", "MODERN",
                  layer_reached="http", http_status=200,
                  headers={"content-type": "application/json"},
                  body_snippet=MODERN_DISCOVER_200),
    ])

    rec = _target(s3_classify.run(input_path=str(in_path),
                                   output_path=str(tmp_path / "03.json")),
                   "modern4.example.com")
    assert rec["modern_supported_versions"] == ["2026-07-28"]


def test_legacy_capture_with_discover_body_is_not_reinterpreted():
    """The legacy-reinterpretation guard, same as MODERN_ERROR's: the identical
    body on a non-MODERN capture must not become modern-era evidence, or the
    frozen golden baseline could be silently redefined."""
    legacy = _capture("1.2.3.45", 443, "legacy2.example.com", "/mcp", "POST",
                       layer_reached="http", http_status=200,
                       headers={"content-type": "application/json"},
                       body_snippet=MODERN_DISCOVER_200)
    ev = s3_classify.capture_evidence(legacy)
    assert "MODERN_DISCOVER" not in ev
    assert s3_classify.classify_mcp_state([legacy]) != "MCP_OPEN"


def test_modern_32022_names_the_servers_real_supported_versions(tmp_path):
    """The measured live -32022: error.data carries both `supported` and
    `requested`. Still definitive modern evidence, and it still names the
    versions - the fallback when the server won't answer our offer."""
    in_path = tmp_path / "02_captures.jsonl"
    modern = _capture("1.2.3.46", 443, "modern5.example.com", "/mcp", "MODERN",
                       layer_reached="http", http_status=400,
                       headers={"content-type": "application/json"},
                       body_snippet='{"jsonrpc":"2.0","id":1,"error":{"code":-32022,'
                                    '"message":"Unsupported protocol version",'
                                    '"data":{"supported":["2026-07-28"],'
                                    '"requested":"2099-12-31"}}}')
    modern["supported_versions"] = ["2026-07-28"]
    _write_captures(in_path, [modern])

    rec = _target(s3_classify.run(input_path=str(in_path),
                                   output_path=str(tmp_path / "03.json")),
                   "modern5.example.com")
    assert rec["mcp_state"] in s3_classify.MCP_POSITIVE_STATES
    assert rec["modern_supported_versions"] == ["2026-07-28"]


def test_modern_32021_missing_client_capability_is_mcp_positive(tmp_path):
    """-32021 MISSING_REQUIRED_CLIENT_CAPABILITY: only a 2026-07-28 server can
    emit it, so it is definitive modern evidence even though it means the
    server refused the request."""
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.2.3.47", 443, "modern6.example.com", "/mcp", "MODERN",
                  layer_reached="http", http_status=400,
                  headers={"content-type": "application/json"},
                  body_snippet='{"jsonrpc":"2.0","id":1,"error":{"code":-32021,'
                               '"message":"Missing required client capability",'
                               '"data":{"requiredCapabilities":["elicitation"]}}}'),
    ])

    rec = _target(s3_classify.run(input_path=str(in_path),
                                   output_path=str(tmp_path / "03.json")),
                   "modern6.example.com")
    assert rec["mcp_state"] in s3_classify.MCP_POSITIVE_STATES
    assert "MODERN_ERROR" in s3_classify.capture_evidence(
        _capture("1.2.3.47", 443, "modern6.example.com", "/mcp", "MODERN",
                  layer_reached="http", http_status=400,
                  body_snippet='{"jsonrpc":"2.0","id":1,"error":{"code":-32021,'
                               '"message":"Missing required client capability"}}'))


def test_rerun_on_same_captures_yields_identical_output(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=406, tier="high"),
        _capture("2.2.2.2", 443, "a.example.com", dns=DNS_NXDOMAIN),
    ])
    out1 = tmp_path / "03_run1.json"
    out2 = tmp_path / "03_run2.json"

    s3_classify.run(input_path=str(in_path), output_path=str(out1))
    s3_classify.run(input_path=str(in_path), output_path=str(out2))

    assert filecmp.cmp(str(out1), str(out2), shallow=False)
    assert read_stage(str(out1)) == read_stage(str(out2))
