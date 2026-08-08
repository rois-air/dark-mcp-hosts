import gzip
import json

from darkhosts.stages import s1_seed
from darkhosts.util_io import read_stage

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


def test_dedupes_by_ip_port_and_writes_seed(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    assert len(records) == 2
    written = read_stage(str(out_path))
    assert written == records

    targets = {(r["ip"], r["port"]) for r in records}
    assert targets == {("1.2.3.4", 443), ("5.6.7.8", 8443)}


def test_first_occurrence_wins_on_duplicate(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    first = next(r for r in records if r["ip"] == "1.2.3.4")
    assert first["hostnames"] == ["a.example.com"]


def test_malformed_line_is_skipped_not_fatal(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    # 4 lines total, one malformed -> only the 2 valid unique targets survive
    assert len(records) == 2


def test_hostnames_and_ssl_cert_survive_unchanged(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    rec = next(r for r in records if r["ip"] == "1.2.3.4")
    assert rec["hostnames"] == ["a.example.com"]
    assert rec["ssl"] == {"cert": {"subject": {"CN": "a.example.com"}}}


def test_every_record_carries_baseline_evidence(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES)

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    assert all(r["baseline_evidence"] == "medium: banner session-id leak" for r in records)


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

    rec = next(r for r in records if r["ip"] == "1.2.3.4")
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

    rec = next(r for r in records if r["ip"] == "1.2.3.4")
    # first line: 2026-07-10, duplicate line: 2026-07-15 - the later one wins
    assert rec["observed_at"] == "2026-07-15T00:00:00.000000"


def test_drop_honeypots_excludes_honeypot_tagged_records_by_default(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES + [json.dumps({
        "ip_str": "10.10.10.10", "port": 443, "hostnames": [], "ssl": {},
        "tags": ["honeypot"],
    })])

    records = s1_seed.run(str(seed_path), output_path=str(out_path))

    assert {(r["ip"], r["port"]) for r in records} == {
        ("1.2.3.4", 443), ("5.6.7.8", 8443),
    }


def test_drop_honeypots_false_keeps_them(tmp_path):
    seed_path = tmp_path / "export.json.gz"
    out_path = tmp_path / "01_seed.json"
    _write_gz(seed_path, LINES + [json.dumps({
        "ip_str": "10.10.10.10", "port": 443, "hostnames": [], "ssl": {},
        "tags": ["honeypot"],
    })])

    records = s1_seed.run(str(seed_path), output_path=str(out_path), drop_honeypots=False)

    assert ("10.10.10.10", 443) in {(r["ip"], r["port"]) for r in records}
