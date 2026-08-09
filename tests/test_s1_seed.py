import gzip
import json
import pathlib

from darkhosts import adapters
from darkhosts.stages import s1_seed
from darkhosts.util_io import read_stage

T16_REGISTRY_FIXTURE = str(
    pathlib.Path(__file__).parent / "fixtures" / "t16_reference" / "registry_page.json"
)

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
