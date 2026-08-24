import gzip
import ipaddress
import json
import pathlib
import re

from darkhosts import adapters
from darkhosts.stages import s1_seed
from darkhosts.util_io import read_stage

T16_REGISTRY_FIXTURE = str(
    pathlib.Path(__file__).parent / "fixtures" / "t16_reference" / "registry_page.json"
)
T24_CENSYS_DIR = pathlib.Path(__file__).parent / "fixtures" / "t24_reference"
T24_CENSYS_FIXTURE = str(T24_CENSYS_DIR / "censys_hosts.jsonl")

LINES = [
    json.dumps({
        "ip_str": "1.2.3.4", "port": 443,
        "hostnames": ["a.example.com"],
        "ssl": {"cert": {"subject": {"CN": "a.example.com"}}},
        "timestamp": "2026-07-10T00:00:00.000000",
        "org": "Example Org", "isp": "Example ISP", "asn": "AS1234",
        "cloud": {"provider": "Amazon", "service": "EC2", "region": "us-east-1"},
        "tags": ["cloud"], "domains": ["example.com"], "product": "nginx",
        "http": {"server": "nginx", "headers_hash": 123, "title": "hi"},
        "_shodan": {"ptr": True},
    }),
    # duplicate (ip, port) - second line for the same target must not add a
    # record, but its later timestamp still updates the darkness clock.
    json.dumps({
        "ip_str": "1.2.3.4", "port": 443,
        "hostnames": ["a.example.com", "b.example.com"],
        "ssl": {"cert": {"subject": {"CN": "a.example.com"}}},
        "timestamp": "2026-07-15T00:00:00.000000",
    }),
    "{not json",
    json.dumps({
        "ip_str": "5.6.7.8", "port": 8443,
        "hostnames": [],
        "ssl": {},
        "timestamp": "2026-07-11T00:00:00.000000",
    }),
]


def _write_gz(path, lines):
    with gzip.open(path, "wt") as f:
        for line in lines:
            f.write(line + "\n")


def _target(records, target_id):
    return next(r for r in records if r["target_id"] == target_id)


def test_dedupes_by_ip_port_before_fan_out_and_writes_seed(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    # 1 name-target (a.example.com, fanned out once despite 2 raw lines) + 1
    # ip-target (5.6.7.8, no usable hostname).
    assert len(records) == 2
    written = read_stage(str(out_path))
    assert written == records

    target_ids = {r["target_id"] for r in records}
    assert target_ids == {"a.example.com:443", "5.6.7.8:8443"}


def test_first_occurrence_wins_on_duplicate_raw_line(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    # The duplicate line's extra hostname (b.example.com) never fans out into
    # its own target - the first occurrence's hostnames list wins.
    assert {r["target_id"] for r in records} == {"a.example.com:443", "5.6.7.8:8443"}


def test_malformed_line_is_skipped_not_fatal(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    # 4 lines total, one malformed -> only the 2 valid unique targets survive
    assert len(records) == 2


def test_connect_ips_and_ssl_survive_unchanged(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    rec = _target(records, "a.example.com:443")
    assert rec["connect_ips"] == ["1.2.3.4"]
    assert rec["kind"] == "name"
    assert rec["ssl"] == {"cert": {"subject": {"CN": "a.example.com"}}}


def test_ip_only_target_when_no_usable_hostname(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    rec = _target(records, "5.6.7.8:8443")
    assert rec["kind"] == "ip"
    assert rec["authority"] == "5.6.7.8"
    assert rec["connect_ips"] == []


def test_every_target_carries_baseline_evidence_source_entry(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    for r in records:
        assert r["sources"][0]["source"] == "shodan"
        assert r["sources"][0]["evidence"] == "medium: banner session-id leak"


def test_plain_json_ndjson_also_works(tmp_path):
    seed_path = tmp_path / "export.json"
    out_path = tmp_path / "01_seed.json"
    seed_path.write_text("\n".join(LINES) + "\n")

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    assert len(records) == 2


def test_meta_fields_survive_from_the_raw_record(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    rec = _target(records, "a.example.com:443")
    assert rec["meta"]["org"] == "Example Org"
    assert rec["meta"]["isp"] == "Example ISP"
    assert rec["meta"]["asn"] == "AS1234"
    assert rec["meta"]["cloud"]["provider"] == "Amazon"
    assert rec["meta"]["tags"] == ["cloud"]
    assert rec["meta"]["domains"] == ["example.com"]
    assert rec["meta"]["product"] == "nginx"
    assert rec["meta"]["http_server"] == "nginx"
    assert rec["meta"]["http_headers_hash"] == 123
    assert rec["meta"]["http_title"] == "hi"
    assert rec["meta"]["shodan_ptr"] is True
    assert rec["meta"]["eol_product"] is False


def test_eol_product_tag_is_surfaced(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, [json.dumps({
        "ip_str": "9.9.9.9", "port": 443, "hostnames": [], "ssl": {},
        "tags": ["eol-product"],
    })])

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    assert records[0]["meta"]["eol_product"] is True


def test_observed_at_tracks_the_latest_timestamp_seen_for_a_target(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    rec = _target(records, "a.example.com:443")
    # first line: 2026-07-10, duplicate line: 2026-07-15 - the later one wins
    assert rec["sources"][0]["observed_at"] == "2026-07-15T00:00:00.000000"


def test_drop_honeypots_excludes_honeypot_tagged_records_by_default(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES + [json.dumps({
        "ip_str": "10.10.10.10", "port": 443, "hostnames": [], "ssl": {},
        "tags": ["honeypot"],
    })])

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    assert {r["target_id"] for r in records} == {"a.example.com:443", "5.6.7.8:8443"}
    # T20: the drop is counted, not just logged, so a later stage's run header
    # can report it.
    stats = json.loads((tmp_path / "01_seed_stats.json").read_text())
    assert stats["dropped_honeypots"] == 1


def test_drop_honeypots_count_is_zero_when_none_are_tagged(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    s1_seed.run(str(seed_path), output_path=str(out_path))

    stats = json.loads((tmp_path / "01_seed_stats.json").read_text())
    assert stats["dropped_honeypots"] == 0


def test_drop_honeypots_false_keeps_them(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES + [json.dumps({
        "ip_str": "10.10.10.10", "port": 443, "hostnames": [], "ssl": {},
        "tags": ["honeypot"],
    })])

    records = s1_seed.run(str(seed_path), output_path=str(out_path), drop_honeypots=False)

    assert "10.10.10.10:443" in {r["target_id"] for r in records}


# ---- T16: multi-source merge -------------------------------------------

def test_crtsh_only_name_is_name_only_no_connect_ips(tmp_path):
    crtsh_path = tmp_path / "02_domains.json"
    crtsh_path.write_text(json.dumps({
        "pre_dedupe_count": 1, "post_dedupe_count": 1,
        "domains": ["mcp.example.net"],
    }))
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), crtsh_path=str(crtsh_path))

    assert len(records) == 1
    rec = records[0]
    assert rec["target_id"] == "mcp.example.net:443"
    assert rec["connect_ips"] == []
    assert rec["sources"][0]["source"] == "crtsh"


def test_name_seen_by_shodan_and_crtsh_merges_into_one_target_both_sources(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    crtsh_path = tmp_path / "02_domains.json"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, [json.dumps({
        "ip_str": "1.2.3.4", "port": 443,
        "hostnames": ["shared.example.com"], "ssl": {},
        "timestamp": "2026-07-10T00:00:00.000000",
    })])
    crtsh_path.write_text(json.dumps({"domains": ["shared.example.com"]}))

    records = s1_seed.run(
        str(seed_path), output_path=str(out_path), crtsh_path=str(crtsh_path))

    assert len(records) == 1
    rec = records[0]
    assert rec["target_id"] == "shared.example.com:443"
    assert rec["connect_ips"] == ["1.2.3.4"]
    sources = {s["source"] for s in rec["sources"]}
    assert sources == {"shodan", "crtsh"}


def test_registry_service_at_three_versions_collapses_to_one_target(tmp_path):
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps({
        "servers": [
            {"server": {"name": "svc", "version": "1.0.0",
                        "remotes": [{"type": "streamable-http", "url": "https://gateway.pipeworx.io/mcp"}]}},
            {"server": {"name": "svc", "version": "1.1.0",
                        "remotes": [{"type": "streamable-http", "url": "https://gateway.pipeworx.io/mcp"}]}},
            {"server": {"name": "svc", "version": "2.0.0",
                        "remotes": [{"type": "streamable-http", "url": "https://gateway.pipeworx.io/mcp"}]}},
        ],
        "metadata": {"count": 3},
    }))
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), registry_path=str(registry_path))

    assert len(records) == 1
    assert records[0]["target_id"] == "gateway.pipeworx.io:443"


def test_registry_dedupes_host_across_many_different_url_paths(tmp_path):
    # A gateway publishing many services at different paths must still
    # collapse to exactly one host - the merge is by target_id, not URL.
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps({
        "servers": [
            {"server": {"remotes": [{"type": "streamable-http",
                                      "url": f"https://gateway.pipeworx.io/svc{i}/mcp"}]}}
            for i in range(20)
        ],
    }))
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), registry_path=str(registry_path))

    assert len(records) == 1
    assert records[0]["target_id"] == "gateway.pipeworx.io:443"
    assert len(records[0]["paths"]) == 20


def test_registry_filters_template_placeholder_hostnames(tmp_path):
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps({
        "servers": [
            {"server": {"remotes": [{"type": "streamable-http",
                                      "url": "https://esrp-mcp-server-{env}.azurewebsites.net/mcp"}]}},
            {"server": {"remotes": [{"type": "streamable-http",
                                      "url": "https://real.azurewebsites.net/mcp"}]}},
        ],
    }))
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), registry_path=str(registry_path))

    assert all("{" not in r["target_id"] for r in records)
    assert {r["target_id"] for r in records} == {"real.azurewebsites.net:443"}


def test_registry_classifies_paas_suffix_and_discards_packages(tmp_path):
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps({
        "servers": [
            {"server": {
                "remotes": [{"type": "streamable-http", "url": "https://tenant.up.railway.app/mcp"}],
                "packages": [{"registry_name": "npm", "name": "some-stdio-only-server"}],
            }},
            {"server": {"remotes": [{"type": "sse", "url": "https://custom.example.org/sse"}]}},
        ],
    }))
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), registry_path=str(registry_path))

    by_id = {r["target_id"]: r for r in records}
    assert by_id["tenant.up.railway.app:443"]["meta"]["paas_suffix"] == "up.railway.app"
    assert by_id["custom.example.org:443"]["meta"]["paas_suffix"] is None
    # packages[] (stdio/local tier) never produces a target of its own
    assert "some-stdio-only-server:443" not in by_id


def test_registry_flags_ephemeral_tunnel_hostnames(tmp_path):
    registry_path = tmp_path / "registry.json"
    registry_path.write_text(json.dumps({
        "servers": [
            {"server": {"remotes": [{"type": "streamable-http",
                                      "url": "https://abcd1234.trycloudflare.com/mcp"}]}},
        ],
    }))
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), registry_path=str(registry_path))

    assert records[0]["meta"]["ephemeral_tunnel"] is True


def test_registry_frozen_page_scale_and_paas_classification(tmp_path):
    # tests/fixtures/t16_reference/: a synthetic frozen registry page (see
    # its README for why synthetic) exercising the parser properties
    # prd.json's T16 acceptance criteria mark as hard assertions - hostname
    # dedup, PaaS classification, template-brace filtering - at the
    # story-cited 1,311-URL-row scale for one gateway, not the 20-row scale
    # the other registry tests above use.
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), registry_path=T16_REGISTRY_FIXTURE)
    by_id = {r["target_id"]: r for r in records}

    assert len(records) == 22
    assert not any("{" in target_id for target_id in by_id)

    assert len(by_id["gateway.pipeworx.io:443"]["paths"]) == 1311
    assert len(by_id["server.smithery.ai:443"]["paths"]) == 216

    expected_paas_ids = {
        f"tenant{n}{suffix}:443" for n, suffix in enumerate(adapters.PAAS_SUFFIXES)
    }
    paas_ids = {tid for tid, r in by_id.items() if r["meta"]["paas_suffix"]}
    assert paas_ids == expected_paas_ids
    for tid in expected_paas_ids:
        suffix = tid.split(":")[0].split(".", 1)[1]
        assert by_id[tid]["meta"]["paas_suffix"] == suffix

    custom_ids = {
        "custom0.example.org:443", "custom1.example.net:443",
        "custom2.example.com:443", "custom3.acme.io:443", "custom4.foobar.dev:443",
    }
    assert custom_ids <= set(by_id)
    for tid in custom_ids:
        assert by_id[tid]["meta"]["paas_suffix"] is None

    assert set(by_id) == expected_paas_ids | custom_ids | {
        "gateway.pipeworx.io:443", "server.smithery.ai:443",
    }


# ---- T24: Censys as a second seed source -------------------------------
#
# Record shape is copied from a real authenticated `censys search --streaming`
# pull; every address here is TEST-NET-3 and every name .example. See
# tests/fixtures/t24_reference/README.md for what each committed line
# exercises and for the two measurements (matched_services is only sometimes
# present; endpoint.hostname is always the IP) that shaped the adapter.


def _censys_endpoint(ip, port, path="/", endpoint_type="HTTP", headers=None,
                     body=None, scan_time="2026-08-10T03:00:00Z", with_http=True):
    endpoint = {
        "endpoint_type": endpoint_type,
        "hostname": ip,
        "ip": ip,
        "path": path,
        "port": port,
        "scan_time": scan_time,
        "transport_protocol": "tcp",
    }
    if with_http:
        endpoint["http"] = {
            "body": body or "",
            "body_size": len(body or ""),
            "headers": {k: {"headers": [v]} for k, v in (headers or {}).items()},
            "protocol": "HTTP/1.1",
            "status_code": 406,
            "status_reason": "Not Acceptable",
            "uri": f"https://{ip}:{port}/",
        }
    return endpoint


def _censys_host(ip="203.0.113.70", port=443, endpoints=None, dns_names=None,
                 cert_names=None, labels=None, matched=(), extra_services=(),
                 scan_time="2026-08-10T03:00:00Z", asn=64510, protocol="HTTP"):
    """One `{"host": {...}}` line, shaped like the real pull. `matched=()`
    means "no matched_services key at all" - which is what 89% of the real
    union pull looks like; pass a list to pin it."""
    service = {
        "banner": "HTTP/1.1 406 Not Acceptable",
        "endpoints": list(endpoints if endpoints is not None else
                          [_censys_endpoint(ip, port, headers={"mcp-session-id": "0" * 32})]),
        "ip": ip,
        "labels": [{"value": v} for v in (labels or ["AI"])],
        "port": port,
        "protocol": protocol,
        "scan_time": scan_time,
        "software": [{"product": "nginx", "vendor": "f5"}],
        "transport_protocol": "tcp",
    }
    if cert_names:
        service["cert"] = {"names": list(cert_names), "parse_status": "success"}
    services = [service] + list(extra_services)
    host = {
        "autonomous_system": {"asn": asn, "name": "EXAMPLE-AS - Example Hosting",
                              "description": "EXAMPLE-AS - Example Hosting"},
        "ip": ip,
        "location": {"country": "United States", "country_code": "US"},
        "service_count": len(services),
        "services": services,
        "whois": {"network": {"name": "Example Netblock Holder"}},
    }
    if dns_names:
        host["dns"] = {"names": list(dns_names),
                       "forward_dns": {n: {"name": n, "record_type": "a"} for n in dns_names}}
    if matched != ():
        host["matched_services"] = list(matched)
    return {"host": host}


def _write_ndjson(path, records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records))


def _censys(tmp_path, records, **kwargs):
    path = tmp_path / "censys.jsonl"
    _write_ndjson(path, records)
    return adapters.censys_export(str(path), **kwargs)


def test_censys_only_matched_services_become_targets(tmp_path):
    # AC1: the committed fixture's first host has service_count 4 (ssh 22,
    # http 80, http 8443, mysql 3306) and exactly one matched_services entry.
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    from_that_host = [t for t in targets if t["connect_ips"] == ["203.0.113.10"]]
    assert from_that_host, "the matched service produced no target at all"
    assert {t["port"] for t in from_that_host} == {8443}
    # ...and the ssh/http-80/mysql siblings produced nothing.
    assert len(from_that_host) == len([t for t in targets
                                       if t["meta"]["censys_service_count"] == 4])


def test_censys_matched_service_without_a_port_matches_on_protocol(tmp_path):
    # Measured: 11 of 575 real matched_services entries carry no port at all.
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    three = [t for t in targets if t["authority"] == "three.example"]
    assert [t["target_id"] for t in three] == ["three.example:80"]


def test_censys_header_lookup_is_case_insensitive(tmp_path):
    # AC2: keys preserve whatever casing the server sent (one real record
    # carried both Content-Length and content-length), and some are
    # underscore-cased. All three spellings must produce the same target.
    variants = ["mcp-session-id", "Mcp-Session-Id", "MCP_SESSION_ID"]
    produced = []
    for i, key in enumerate(variants):
        record = _censys_host(
            ip=f"203.0.113.7{i}", dns_names=["case.example"],
            endpoints=[_censys_endpoint(f"203.0.113.7{i}", 443, headers={key: "0" * 32})],
        )
        targets = _censys(tmp_path, [record])
        assert len(targets) == 1
        produced.append(targets[0])

    canonical, *rest = produced
    for other in rest:
        stripped = {k: v for k, v in other.items() if k not in ("connect_ips", "meta")}
        assert stripped == {k: v for k, v in canonical.items()
                            if k not in ("connect_ips", "meta")}
        assert other["sources"][0]["evidence"] == canonical["sources"][0]["evidence"]


def test_censys_header_lookup_ignores_a_key_that_merely_contains_the_term(tmp_path):
    record = _censys_host(
        dns_names=["notmcp.example"],
        endpoints=[_censys_endpoint("203.0.113.70", 443,
                                    headers={"x-not-mcp-session-id-really": "1"})],
    )
    targets = _censys(tmp_path, [record])

    # No response-level evidence anywhere -> no service selected -> no target.
    assert targets == []


def test_censys_name_seen_by_shodan_too_merges_into_one_target(tmp_path):
    # AC3: one target, two sources entries, one shallow-merged meta with no
    # duplicated org/asn keys.
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, [json.dumps({
        "ip_str": "203.0.113.99", "port": 443,
        "hostnames": ["shared.example"], "ssl": {},
        "org": "Shodan Org", "asn": "AS64599",
        "timestamp": "2026-07-10T00:00:00.000000",
    })])

    records = s1_seed.run(str(seed_path), output_path=str(out_path),
                          censys_path=T24_CENSYS_FIXTURE)

    rec = _target(records, "shared.example:443")
    assert {s["source"] for s in rec["sources"]} == {"shodan", "censys"}
    assert sorted(rec["connect_ips"]) == ["203.0.113.50", "203.0.113.99"]
    # The first source to fill a key keeps it; nothing doubles up under a
    # Censys-flavoured alias.
    assert rec["meta"]["org"] == "Shodan Org"
    assert rec["meta"]["asn"] == "AS64599"
    assert "autonomous_system" not in rec["meta"]
    assert "whois" not in rec["meta"]
    # ...and the Censys-only keys are still there after the merge.
    assert rec["meta"]["censys_country_code"] == "US"


def test_censys_host_with_no_usable_name_is_an_ip_target_shaped_like_shodans(tmp_path):
    # AC4: identical in shape to what shodan_export produces for the same case.
    censys_targets = _censys(tmp_path, [_censys_host(ip="203.0.113.71")])
    shodan_path = tmp_path / "export.json.gz"
    _write_gz(shodan_path, [json.dumps({
        "ip_str": "203.0.113.71", "port": 443, "hostnames": [], "ssl": {},
    })])
    shodan_targets = adapters.shodan_export(str(shodan_path))

    assert len(censys_targets) == 1
    censys_target, shodan_target = censys_targets[0], shodan_targets[0]
    assert censys_target["target_id"] == shodan_target["target_id"] == "203.0.113.71:443"
    assert set(censys_target) == set(shodan_target)
    for key in ("authority", "port", "kind", "connect_ips", "aliases"):
        assert censys_target[key] == shodan_target[key], key
    # `paths` is deliberately NOT compared for equality: this asserts identical
    # SHAPE, and the two sources carry different information. A Shodan banner
    # names no path at all; a Censys record names the paths it saw evidence on,
    # which here is root. Both are lists of str - that is the shape contract.
    assert shodan_target["paths"] == []
    assert censys_target["paths"] == ["/"]
    assert censys_target["kind"] == "ip"
    assert censys_target["connect_ips"] == []


def test_censys_observed_at_is_that_services_scan_time(tmp_path):
    # AC5: sources[].observed_at maps from services[].scan_time, and
    # s6._days_since_last_seen computes against it.
    from datetime import datetime, timezone

    from darkhosts.stages import s6_output

    targets = adapters.censys_export(T24_CENSYS_FIXTURE)
    rec = next(t for t in targets if t["target_id"] == "shared.example:443")

    assert rec["sources"][0]["observed_at"] == "2026-08-10T01:00:00Z"
    now = datetime(2026, 8, 20, 1, 0, 0, tzinfo=timezone.utc)
    assert s6_output._days_since_last_seen(rec["sources"][0]["observed_at"], now) == 10


def test_censys_observed_at_is_the_matched_services_own_scan_time_not_the_hosts(tmp_path):
    other = {
        "ip": "203.0.113.72", "port": 22, "protocol": "SSH", "transport_protocol": "tcp",
        "scan_time": "2026-08-10T09:00:00Z", "banner": "SSH-2.0-OpenSSH_9.6",
    }
    record = _censys_host(ip="203.0.113.72", dns_names=["clock.example"],
                          scan_time="2026-08-10T04:00:00Z", extra_services=[other])

    targets = _censys(tmp_path, [record])

    assert [t["sources"][0]["observed_at"] for t in targets] == ["2026-08-10T04:00:00Z"]


def test_both_adapters_share_one_name_filter(tmp_path, monkeypatch):
    # AC6: a suffix list appearing in two places fails review, so both
    # adapters must route through the same helper.
    calls = []
    real = adapters.filter_usable_names

    def spy(candidates):
        calls.append(list(candidates))
        return real(candidates)

    monkeypatch.setattr(adapters, "filter_usable_names", spy)

    shodan_path = tmp_path / "export.json.gz"
    _write_gz(shodan_path, [json.dumps({
        "ip_str": "203.0.113.73", "port": 443,
        "hostnames": ["keep.example"], "ssl": {},
    })])
    adapters.shodan_export(str(shodan_path))
    assert calls, "shodan_export does not call the shared name filter"

    calls.clear()
    adapters.censys_export(T24_CENSYS_FIXTURE)
    assert calls, "censys_export does not call the shared name filter"


def test_the_cloud_ptr_suffix_list_exists_in_exactly_one_place():
    code = [line for line in pathlib.Path(adapters.__file__).read_text().splitlines()
            if not line.strip().startswith("#")]
    # Defined once, and read from exactly one place (the shared filter).
    for token in ("_CLOUD_PTR_SUFFIXES", "_HOST_JUNK"):
        assert sum(line.count(token) for line in code) == 2, token


def test_censys_names_go_through_the_wildcard_junk_and_cloud_ptr_filter(tmp_path):
    # The committed fixture's shared.example cert carries a wildcard, a
    # cloud-PTR generic and localhost alongside the one real name.
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    from_that_host = [t for t in targets if t["connect_ips"] == ["203.0.113.50"]]
    assert [t["authority"] for t in from_that_host] == ["shared.example"]
    assert from_that_host[0]["aliases"] == []


def test_censys_ip_literal_and_wildcard_only_host_falls_back_to_an_ip_target(tmp_path):
    record = _censys_host(ip="203.0.113.74", dns_names=["203.0.113.74"],
                          cert_names=["*.example", "localhost"])

    targets = _censys(tmp_path, [record])

    assert [t["target_id"] for t in targets] == ["203.0.113.74:443"]
    assert targets[0]["kind"] == "ip"


def test_censys_names_come_from_dns_then_cert_and_fan_out_with_aliases(tmp_path):
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    fanned = sorted(t["target_id"] for t in targets if t["connect_ips"] == ["203.0.113.10"])
    assert fanned == ["mcp.one.example:8443", "one.example:8443"]
    by_id = {t["target_id"]: t for t in targets}
    assert by_id["one.example:8443"]["aliases"] == ["mcp.one.example"]
    assert by_id["one.example:8443"]["kind"] == "name"


def test_censys_endpoint_hostname_is_skipped_when_it_equals_the_ip(tmp_path):
    # Measured: endpoint.hostname is the IP on every endpoint of all 4,239
    # real hosts, so it must never leak in as an authority.
    record = _censys_host(ip="203.0.113.75", dns_names=["named.example"])

    targets = _censys(tmp_path, [record])

    assert [t["authority"] for t in targets] == ["named.example"]


def test_censys_endpoint_hostname_is_used_when_it_is_a_real_vhost(tmp_path):
    endpoint = _censys_endpoint("203.0.113.76", 443, headers={"mcp-session-id": "0" * 32})
    endpoint["hostname"] = "vhost.example"
    record = _censys_host(ip="203.0.113.76", endpoints=[endpoint], dns_names=["second.example"])

    targets = _censys(tmp_path, [record])

    # endpoint.hostname first, then the host's DNS names.
    assert [t["authority"] for t in targets] == ["vhost.example", "second.example"]


def test_censys_mcp_endpoint_without_http_still_yields_a_target(tmp_path):
    # AC9: the endpoints Censys itself classified as MCP are metadata-only -
    # no http sub-object at all on any of the 601 in the real pull. They must
    # not KeyError and must not be silently dropped.
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    rec = next(t for t in targets if t["target_id"] == "203.0.113.20:443")
    assert rec["meta"]["censys_mcp_endpoint"] is True
    assert "MCP" in rec["meta"]["censys_endpoint_types"]
    assert "endpoint_type=MCP" in rec["sources"][0]["evidence"]


def test_censys_mcp_classification_is_carried_on_the_matched_target_too(tmp_path):
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    rec = next(t for t in targets if t["target_id"] == "one.example:8443")
    assert rec["meta"]["censys_mcp_endpoint"] is True
    # ...and every path Censys saw it at rides along for stage 2 to knock on,
    # root included: this service carries evidence at BOTH "/" and "/mcp", and
    # "/" is no longer dropped (see _censys_evidenced_paths - it is where
    # Censys reports evidence most often, and since T33 seed paths are walked
    # exhaustively while root-as-a-guess gets skipped on an earlier hit).
    assert rec["paths"] == ["/", "/mcp"]


def test_censys_path_alone_is_never_evidence(tmp_path):
    # A /mcp path with no response-level evidence must select nothing: a bare
    # path term selects ~112,000 hosts with zero MCP evidence.
    record = _censys_host(
        ip="203.0.113.77", dns_names=["pathonly.example"],
        endpoints=[_censys_endpoint("203.0.113.77", 443, path="/mcp",
                                    headers={"Server": "nginx"})],
    )

    assert _censys(tmp_path, [record]) == []


def test_censys_selects_services_by_response_evidence_when_matched_services_is_absent(tmp_path):
    # Measured: matched_services is present on only 500 of the 4,239 hosts in
    # the real union pull. Without a fallback the other 3,739 yield nothing.
    quiet = {
        "ip": "203.0.113.78", "port": 8080, "protocol": "HTTP", "transport_protocol": "tcp",
        "scan_time": "2026-08-10T05:00:00Z",
        "endpoints": [_censys_endpoint("203.0.113.78", 8080, headers={"Server": "nginx"})],
    }
    record = _censys_host(ip="203.0.113.78", dns_names=["fallback.example"],
                          extra_services=[quiet])

    targets = _censys(tmp_path, [record])

    assert [t["target_id"] for t in targets] == ["fallback.example:443"]
    assert targets[0]["meta"]["censys_matched_via"] == "response_evidence"


def test_censys_cors_expose_header_counts_as_evidence(tmp_path):
    # The single largest bucket in the real pull: 3,489 of 4,239 hosts.
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    rec = next(t for t in targets if t["target_id"] == "six.example:443")
    assert "cors" in rec["sources"][0]["evidence"]
    assert rec["meta"]["censys_matched_via"] == "response_evidence"


def test_censys_body_term_counts_as_evidence(tmp_path):
    record = _censys_host(
        ip="203.0.113.79", dns_names=["body.example"],
        endpoints=[_censys_endpoint("203.0.113.79", 443, headers={"Server": "nginx"},
                                    body='{"jsonrpc":"2.0","mcp-session-id":"x"}')],
    )

    targets = _censys(tmp_path, [record])

    assert [t["target_id"] for t in targets] == ["body.example:443"]
    assert "body" in targets[0]["sources"][0]["evidence"]


def test_censys_matched_service_with_no_visible_evidence_says_so(tmp_path):
    # 489 of the 500 real hosts that carry matched_services have no
    # response-level evidence left in the returned record. Trusting Censys's
    # own attribution is right; claiming evidence we cannot see is not.
    record = _censys_host(
        ip="203.0.113.80", dns_names=["opaque.example"],
        matched=[{"port": 443, "protocol": "HTTP", "transport_protocol": "tcp"}],
        endpoints=[_censys_endpoint("203.0.113.80", 443, headers={"Server": "nginx"})],
    )

    targets = _censys(tmp_path, [record])

    assert [t["target_id"] for t in targets] == ["opaque.example:443"]
    assert targets[0]["meta"]["censys_matched_via"] == "matched_services"
    assert "no mcp header/body evidence" in targets[0]["sources"][0]["evidence"]


def test_censys_meta_uses_the_same_key_names_as_the_shodan_adapter(tmp_path):
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    rec = next(t for t in targets if t["target_id"] == "one.example:8443")
    assert rec["meta"]["org"] == "EXAMPLE-AS - Example Hosting"
    assert rec["meta"]["asn"] == "AS64500"
    assert rec["meta"]["isp"] == "Example Netblock Holder"
    assert rec["meta"]["tags"] == ["AI", "WEB_TECHNOLOGY"]
    assert rec["meta"]["http_server"] == "nginx/1.24.0 (Ubuntu)"
    assert rec["meta"]["product"] == "nginx"
    assert rec["meta"]["timestamp"] == "2026-08-09T22:12:00Z"
    assert rec["meta"]["censys_country_code"] == "US"
    assert rec["meta"]["censys_operating_system"] == "ubuntu"
    # every key it sets is either one _meta() also uses, or censys_-prefixed
    shodan_meta_keys = set(adapters._meta({}))
    for key in rec["meta"]:
        assert key in shodan_meta_keys or key.startswith("censys_"), key


def test_censys_org_falls_back_to_whois_when_the_as_has_no_name(tmp_path):
    record = _censys_host(ip="203.0.113.81", dns_names=["whois.example"])
    record["host"]["autonomous_system"].pop("name")
    record["host"]["whois"]["organization"] = {"name": "Example Whois Org"}

    targets = _censys(tmp_path, [record])

    assert targets[0]["meta"]["org"] == "Example Whois Org"


def test_censys_honeypot_labelled_hosts_are_dropped_and_counted(tmp_path):
    stats = {}
    targets = adapters.censys_export(T24_CENSYS_FIXTURE, stats=stats)

    assert not any("203.0.113.40" in (t["connect_ips"] or []) for t in targets)
    assert not any(t["authority"] == "four.example" for t in targets)
    assert stats["dropped_honeypots"] == 1


def test_censys_honeypots_are_kept_when_the_drop_is_switched_off(tmp_path):
    targets = adapters.censys_export(T24_CENSYS_FIXTURE, drop_honeypots=False)

    assert any(t["authority"] == "four.example" for t in targets)


def test_honeypot_drops_from_both_sources_add_up_in_one_stat(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, [json.dumps({
        "ip_str": "203.0.113.98", "port": 443, "hostnames": [], "ssl": {},
        "tags": ["honeypot"],
    })])

    s1_seed.run(str(seed_path), output_path=str(out_path), censys_path=T24_CENSYS_FIXTURE)

    stats = json.loads((tmp_path / "01_seed_stats.json").read_text())
    assert stats["dropped_honeypots"] == 2


def test_censys_malformed_line_is_skipped_not_fatal(tmp_path):
    path = tmp_path / "censys.jsonl"
    path.write_text("\n".join([
        json.dumps(_censys_host(ip="203.0.113.82", dns_names=["ok.example"])),
        "{not json",
        "",
        json.dumps({"host": {"services": []}}),
        json.dumps({"not_a_host": {}}),
    ]) + "\n")

    targets = adapters.censys_export(str(path))

    assert [t["target_id"] for t in targets] == ["ok.example:443"]


def test_censys_source_name_and_query_provenance(tmp_path):
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)

    for t in targets:
        assert t["sources"][0]["source"] == "censys"
        assert t["sources"][0]["query"] == adapters.CENSYS_QUERY
    # provenance only - the response-level union query, no bare path term
    assert "mcp-session-id" in adapters.CENSYS_QUERY
    assert "path" not in adapters.CENSYS_QUERY


def test_censys_is_registered_in_the_adapters_dict():
    assert adapters.ADAPTERS["censys_export"] is adapters.censys_export


def test_s1_run_with_only_a_censys_path_writes_the_seed(tmp_path):
    out_path = tmp_path / "01_seed.json"

    records = s1_seed.run(output_path=str(out_path), censys_path=T24_CENSYS_FIXTURE)

    assert read_stage(str(out_path)) == records
    assert {r["target_id"] for r in records} == {
        "one.example:8443", "mcp.one.example:8443", "203.0.113.20:443",
        "three.example:80", "shared.example:443", "six.example:443",
    }


def test_t24_fixture_carries_no_real_host_identifiers():
    # AC8: disclosure discipline - every address in TEST-NET-3, every name
    # under .example. The one exception is a synthetic cloud-PTR generic
    # (built from the same TEST-NET-3 address) which exists only to prove the
    # _CLOUD_PTR_SUFFIXES filter fires; it names a provider's netblock, never
    # a deployer's host.
    net = ipaddress.ip_network("203.0.113.0/24")
    allowed = adapters._CLOUD_PTR_SUFFIXES

    for path in sorted(T24_CENSYS_DIR.iterdir()):
        text = path.read_text()
        for token in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
            assert ipaddress.ip_address(token) in net, f"{path.name}: {token}"

    for record in (json.loads(line) for line in
                   open(T24_CENSYS_FIXTURE) if line.strip()):
        host = record["host"]
        names = list((host.get("dns") or {}).get("names") or [])
        for service in host.get("services") or []:
            names += list((service.get("cert") or {}).get("names") or [])
            for endpoint in service.get("endpoints") or []:
                names.append(endpoint.get("hostname"))
        for name in filter(None, names):
            name = name.lstrip("*.")
            assert (name.endswith(".example") or name == "localhost"
                    or name.endswith(allowed)
                    or ipaddress.ip_address(name) in net), name


def test_censys_service_evidenced_only_at_root_yields_root_as_a_probe_hint():
    """The population the root-hint fix exists for.

    Before it, a service whose ONLY evidenced endpoint was "/" produced an
    empty `paths` list, so root was left to PRIMARY_PATHS - where it sits third
    and is skipped whenever an earlier guess hits. Root is where Censys reports
    MCP evidence most often (4,743 endpoints against 504 at "/mcp"), so that
    was the single most-evidenced path being demoted to a guess.
    """
    targets = adapters.censys_export(T24_CENSYS_FIXTURE)
    by_id = {t["target_id"]: t for t in targets}

    # These two carry evidence at "/" and nowhere else; before the fix both
    # produced an empty `paths` list.
    assert by_id["shared.example:443"]["paths"] == ["/"]
    assert by_id["six.example:443"]["paths"] == ["/"]
    # A service evidenced at both keeps both, root first as Censys ordered it.
    assert by_id["one.example:8443"]["paths"] == ["/", "/mcp"]
    # A service evidenced only at "/mcp" is unaffected - root is a hint here,
    # never an assumption.
    assert by_id["three.example:80"]["paths"] == ["/mcp"]


def test_censys_empty_endpoint_path_is_still_dropped(tmp_path):
    """An empty path is not root and must not be laundered into one.

    Stage 2's RFC 9728 harvest has been observed probing a literal "" (10
    captures in snapshot 2026-08-16, 13 in 2026-08-13), which records under a
    path that matches nothing and is invisible to any root-coverage check.
    The adapter must not add to that.
    """
    record = _censys_host(
        ip="203.0.113.90", dns_names=["empty.example"],
        endpoints=[_censys_endpoint("203.0.113.90", 443, path="",
                                    endpoint_type="MCP")],
    )
    targets = _censys(tmp_path, [record])
    assert targets, "an MCP-classified endpoint must still yield a target"
    assert targets[0]["paths"] == []
