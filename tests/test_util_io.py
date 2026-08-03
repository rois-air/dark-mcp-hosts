import os

import pytest

from darkhosts.util_io import append_jsonl, read_jsonl, read_stage, write_stage


def test_write_then_read_round_trip(tmp_path):
    path = tmp_path / "sub" / "01_seed.json"
    records = {"a": 1, "b": [1, 2, 3]}

    write_stage(str(path), records)

    assert read_stage(str(path)) == records


class Unserializable:
    pass


def test_write_stage_never_leaves_partial_file_on_failure(tmp_path):
    path = tmp_path / "out.json"
    write_stage(str(path), {"existing": True})

    with pytest.raises(TypeError):
        write_stage(str(path), {"bad": Unserializable()})

    # destination must be untouched by the failed write, and no leftover temp file
    assert read_stage(str(path)) == {"existing": True}
    leftovers = [f for f in os.listdir(tmp_path) if f.startswith(".tmp-")]
    assert leftovers == []


def test_read_jsonl_on_missing_file_returns_empty_list(tmp_path):
    path = tmp_path / "sub" / "02_captures.jsonl"
    assert read_jsonl(str(path)) == []


def test_append_jsonl_then_read_jsonl_round_trips_every_record(tmp_path):
    path = tmp_path / "sub" / "02_captures.jsonl"

    append_jsonl(str(path), {"target": "1.2.3.4:443", "tier": "high"})
    append_jsonl(str(path), {"target": "5.6.7.8:443", "tier": None})

    assert read_jsonl(str(path)) == [
        {"target": "1.2.3.4:443", "tier": "high"},
        {"target": "5.6.7.8:443", "tier": None},
    ]
