"""R02: read one target's whole pipeline history out of a run directory,
read-only.

RV27: 02_captures.jsonl (128-229MB in the loaded arms) is no longer scanned
fresh per call - a bulk caller asking about every target in a run (the
claimable-endpoints page) re-parsing the whole file once per target is
exactly the O(rows x filesize) blow-up that made `/claimable` never return.
It is now parsed once per (path, mtime_ns, size) identity into a
target_id-keyed index, reused for every other target in the same run
directory - see test_a_second_target_in_the_same_run_reuses_the_index below.

Fully offline: every fixture run directory is built under tmp_path in the
test itself, never read from a live snapshot.
"""
import json
import os

import pytest

from analysis import pipeline_reader as pr


def _write_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(obj, f)


def _write_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def _build_run(run_dir, seed=None, captures=None, state=None, verdicts=None,
                candidates=None, llm=None):
    run_dir = str(run_dir)
    if seed is not None:
        _write_json(os.path.join(run_dir, pr.SEED_FILE), seed)
    if captures is not None:
        _write_jsonl(os.path.join(run_dir, pr.CAPTURES_FILE), captures)
    if state is not None:
        _write_json(os.path.join(run_dir, pr.STATE_FILE), state)
    if verdicts is not None:
        _write_json(os.path.join(run_dir, pr.VERDICTS_FILE), verdicts)
    if llm is not None:
        _write_json(os.path.join(run_dir, pr.LLM_FILE), llm)
    if candidates is not None:
        _write_json(os.path.join(run_dir, "out", "candidates.json"), candidates)
    return run_dir


_TARGET = "target-a.example:443"


def _capture_row(target_id, path, headers=None, body_snippet=None):
    return {
        "target_id": target_id, "ip": None, "port": 443, "host": target_id.split(":")[0],
        "path": path, "final_host": target_id.split(":")[0], "final_path": path,
        "method": "MODERN", "layer_reached": "http", "dns": {"status": "OK"},
        "http_status": 200, "headers": headers or {"server": "nginx"},
        "body_snippet": body_snippet or "hello", "tier": None, "error": None,
        "cert_valid": True, "observed_at": "2026-08-22T00:00:00Z",
    }


# --- AC1: exactly one target's rows, in file order, headers/body intact ------

def test_read_captures_returns_only_the_requested_target_in_file_order(tmp_path):
    rows = [
        _capture_row("other.example:443", "/mcp"),
        _capture_row(_TARGET, "/mcp", headers={"server": "cloudflare", "cf-ray": "abc"},
                     body_snippet="first"),
        _capture_row("another.example:443", "/sse"),
        _capture_row(_TARGET, "/sse", body_snippet="second"),
    ]
    run_dir = _build_run(tmp_path, captures=rows)

    got = pr.read_captures(run_dir, _TARGET)

    assert [r["path"] for r in got] == ["/mcp", "/sse"]
    assert got[0]["body_snippet"] == "first"
    assert got[0]["headers"] == {"server": "cloudflare", "cf-ray": "abc"}
    assert got[1]["body_snippet"] == "second"


# --- RV27: the file is parsed once per run directory, not once per target ---

def test_a_second_target_in_the_same_run_reuses_the_index(tmp_path, monkeypatch):
    rows = [
        _capture_row("other.example:443", "/mcp"),
        _capture_row(_TARGET, "/mcp"),
        _capture_row("another.example:443", "/sse"),
        _capture_row(_TARGET, "/sse"),
        _capture_row("third.example:443", "/v1/mcp"),
    ]
    run_dir = _build_run(tmp_path, captures=rows)

    calls = []
    real_loads = json.loads

    def counting_loads(s, *a, **kw):
        calls.append(s)
        return real_loads(s, *a, **kw)

    monkeypatch.setattr(pr.json, "loads", counting_loads)

    first = pr.read_captures(run_dir, _TARGET)
    assert len(first) == 2
    assert len(calls) == len(rows), "the first call for this run directory parses every line once"

    calls.clear()
    second = pr.read_captures(run_dir, "another.example:443")

    assert len(second) == 1
    assert calls == [], "a second target in the SAME run directory must not re-parse the file"


# --- AC3: read-only - no file touched, no new path created -----------------

def test_reader_never_writes_or_creates_a_path_under_the_run_dir(tmp_path):
    run_dir = _build_run(
        tmp_path,
        seed=[{"target_id": _TARGET, "authority": "target-a.example", "port": 443}],
        captures=[_capture_row(_TARGET, "/mcp")],
        state=[{"target_id": _TARGET, "host": "target-a.example", "resolution_status": "ALIVE_MCP"}],
        verdicts=[{"target_id": _TARGET, "host": "target-a.example",
                   "verdict": {"takeoverable": False}}],
        candidates={"header": {}, "candidates": [{"target": _TARGET}]},
    )

    before = {}
    for root, _dirs, files in os.walk(run_dir):
        for name in files:
            p = os.path.join(root, name)
            st = os.stat(p)
            before[p] = (st.st_mtime_ns, st.st_size)

    pr.read_target(run_dir, _TARGET)

    after_paths = set()
    for root, _dirs, files in os.walk(run_dir):
        for name in files:
            after_paths.add(os.path.join(root, name))

    assert after_paths == set(before)
    for p, (mtime, size) in before.items():
        st = os.stat(p)
        assert (st.st_mtime_ns, st.st_size) == (mtime, size), p


# --- AC4: missing file vs. missing key are different, neither collapses ----

def test_no_candidates_file_at_all_yields_unknown_for_stage_six(tmp_path):
    run_dir = _build_run(tmp_path, seed=[{"target_id": _TARGET}])
    assert pr.read_candidate(run_dir, _TARGET) == pr.UNKNOWN


def test_candidate_row_without_contradictions_key_yields_unknown_not_empty_list(tmp_path):
    run_dir = _build_run(
        tmp_path,
        candidates={"header": {}, "candidates": [{"target": _TARGET, "hosts": ["target-a.example"]}]},
    )
    row = pr.read_candidate(run_dir, _TARGET)
    assert row != pr.UNKNOWN
    assert row["contradictions"] == pr.UNKNOWN
    assert row["contradictions"] != []


def test_missing_and_empty_dont_collapse_to_the_same_value(tmp_path):
    missing_dir = _build_run(tmp_path / "missing", seed=[{"target_id": _TARGET}])
    present_dir = _build_run(
        tmp_path / "present",
        candidates={"header": {}, "candidates": [{"target": _TARGET}]},
    )
    assert pr.read_candidate(missing_dir, _TARGET) == pr.UNKNOWN
    present_row = pr.read_candidate(present_dir, _TARGET)
    assert present_row["contradictions"] == pr.UNKNOWN
    assert pr.read_candidate(missing_dir, _TARGET) != present_row


def test_absent_05_llm_file_reads_unknown_never_zero_or_none(tmp_path):
    run_dir = _build_run(tmp_path, seed=[{"target_id": _TARGET}])
    assert pr.read_llm(run_dir, _TARGET) == pr.UNKNOWN
    assert pr.read_llm(run_dir, _TARGET) != 0
    assert pr.read_llm(run_dir, _TARGET) is not None


# --- AC5: probe mode is not named like an HTTP verb; no fabricated headers -

def test_probe_mode_field_is_not_named_method(tmp_path):
    run_dir = _build_run(tmp_path, captures=[_capture_row(_TARGET, "/mcp")])
    got = pr.read_captures(run_dir, _TARGET)
    assert got[0]["probe_mode"] == "MODERN"
    assert "method" not in got[0]


def test_no_request_headers_field_is_fabricated(tmp_path):
    run_dir = _build_run(tmp_path, captures=[_capture_row(_TARGET, "/mcp")])
    got = pr.read_captures(run_dir, _TARGET)
    assert "request_headers" not in got[0]
    assert got[0]["headers"] == {"server": "nginx"}


# --- read_target assembles every stage in pipeline order -------------------

def test_read_target_assembles_all_stages(tmp_path):
    run_dir = _build_run(
        tmp_path,
        seed=[{"target_id": _TARGET, "authority": "target-a.example", "port": 443}],
        captures=[_capture_row(_TARGET, "/mcp")],
        state=[{"target_id": _TARGET, "host": "target-a.example", "resolution_status": "ALIVE_MCP"}],
        verdicts=[{"target_id": _TARGET, "host": "target-a.example",
                   "verdict": {"takeoverable": False}}],
        candidates={"header": {}, "candidates": [{"target": _TARGET, "llm": None}]},
    )

    out = pr.read_target(run_dir, _TARGET)

    assert out["seed"]["authority"] == "target-a.example"
    assert len(out["captures"]) == 1
    assert out["state"]["resolution_status"] == "ALIVE_MCP"
    assert len(out["verdicts"]) == 1
    assert out["verdicts"][0]["verdict"]["takeoverable"] is False
    assert out["llm"] == pr.UNKNOWN  # no 05_llm.json in this fixture
    assert out["candidates"]["contradictions"] == pr.UNKNOWN
    assert out["candidates"]["llm"] is None


def test_target_absent_from_a_present_stage_file_is_none_not_unknown(tmp_path):
    run_dir = _build_run(tmp_path, seed=[{"target_id": "someone-else.example:443"}])
    assert pr.read_seed(run_dir, _TARGET) is None
