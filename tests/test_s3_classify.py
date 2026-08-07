import filecmp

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
             dns=None, http_status=None, tier=None):
    return {
        "ip": ip, "port": port, "host": host, "path": path, "method": method,
        "layer_reached": layer_reached, "dns": dns or DNS_OK,
        "http_status": http_status, "headers": {}, "body_snippet": "",
        "tier": tier, "error": None, "observed_at": "2026-01-01T00:00:00+00:00",
    }


def _write_captures(path, captures):
    for c in captures:
        append_jsonl(str(path), c)


def _target(records, ip):
    return next(r for r in records if r["ip"] == ip)


def test_high_tier_capture_is_alive_mcp(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("1.1.1.1", 443, "mcp.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=406, tier="high"),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    assert _target(records, "1.1.1.1")["resolution_status"] == "ALIVE_MCP"


def test_every_host_nxdomain_is_no_dns_and_dark(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("2.2.2.2", 443, "a.example.com", dns=DNS_NXDOMAIN),
        _capture("2.2.2.2", 443, "b.example.com", dns=DNS_NO_RECORDS),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "2.2.2.2")["resolution_status"]
    assert status == "NO_DNS"
    assert status in s3_classify.DARK_STATUSES


def test_dangling_cname_final_target_unresolved(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("3.3.3.3", 443, "old.example.com", dns=DNS_DANGLING),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "3.3.3.3")["resolution_status"]
    assert status == "DANGLING_CNAME"
    assert status in s3_classify.DARK_STATUSES


def test_http_answer_without_mcp_tier_is_alive_not_mcp(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("4.4.4.4", 443, "web.example.com", "/mcp", "GET",
                  layer_reached="http", http_status=200, tier=None),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "4.4.4.4")["resolution_status"]
    assert status == "ALIVE_NOT_MCP"
    assert status not in s3_classify.DARK_STATUSES


def test_servfail_timeout_only_is_inconclusive_and_excluded(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("5.5.5.5", 443, "flaky.example.com", dns=DNS_TIMEOUT),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "5.5.5.5")["resolution_status"]
    assert status == "INCONCLUSIVE"
    assert status not in s3_classify.DARK_STATUSES


def test_dead_a_record_when_dns_ok_but_every_connection_failed(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    _write_captures(in_path, [
        _capture("6.6.6.6", 443, "dead.example.com", "/mcp", "GET",
                  layer_reached="tcp", dns=DNS_OK),
    ])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    status = _target(records, "6.6.6.6")["resolution_status"]
    assert status == "DEAD_A_RECORD"
    assert status in s3_classify.DARK_STATUSES


def test_bad_cert_http_is_alive_and_flagged(tmp_path):
    in_path = tmp_path / "02_captures.jsonl"
    c = _capture("7.7.7.7", 443, "expired.example.com", "/mcp", "GET",
                 layer_reached="http", http_status=200, tier=None)
    c["cert_valid"] = False
    _write_captures(in_path, [c])

    records = s3_classify.run(input_path=str(in_path), output_path=str(tmp_path / "03.json"))
    rec = _target(records, "7.7.7.7")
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
    status = _target(records, "8.8.8.8")["resolution_status"]
    assert status == "ALIVE_NOT_MCP"
    assert status not in s3_classify.DARK_STATUSES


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
