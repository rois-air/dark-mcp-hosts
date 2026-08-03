import gzip
import json

from darkhosts.stages import s1_seed
from darkhosts.util_io import read_stage

LINES = [
    json.dumps({
        "ip_str": "1.2.3.4", "port": 443,
        "hostnames": ["a.example.com"],
        "ssl": {"cert": {"subject": {"CN": "a.example.com"}}},
    }),
    # duplicate (ip, port) - second line for the same target must not add a record
    json.dumps({
        "ip_str": "1.2.3.4", "port": 443,
        "hostnames": ["a.example.com", "b.example.com"],
        "ssl": {"cert": {"subject": {"CN": "a.example.com"}}},
    }),
    "{not json",
    json.dumps({
        "ip_str": "5.6.7.8", "port": 8443,
        "hostnames": [],
        "ssl": {},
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
