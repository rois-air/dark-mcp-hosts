import csv
from datetime import datetime, timezone

from darkhosts.stages import s6_output
from darkhosts.util_io import append_jsonl, read_stage, write_stage


def _state(ip, port, status, hosts):
    return {
        "ip": ip, "port": port, "resolution_status": status,
        "evidence": {"reason": "test", "hosts": hosts},
    }


def _capture(ip, port, host, observed_at):
    return {
        "ip": ip, "port": port, "host": host, "path": "/mcp", "method": "GET",
        "layer_reached": "http", "dns": {"status": "OK", "a": ["1.2.3.4"], "aaaa": [], "cname_chain": []},
        "http_status": 200, "headers": {}, "body_snippet": "", "tier": None,
        "error": None, "observed_at": observed_at,
    }


def _verdict(ip, port, status, hosts, takeoverable, method="NONE", platform=None, confidence="low"):
    return {
        "ip": ip, "port": port, "host": hosts[0] if hosts else None,
        "resolution_status": status,
        "judged_host": hosts[0] if hosts else None,
        "rdap_status": "INCONCLUSIVE",
        "verdict": {
            "takeoverable": takeoverable, "method": method,
            "platform": platform, "confidence": confidence, "review": False,
        },
    }


def _llm(ip, port, is_plausibly_mcp=True, priority="high", one_line_verdict="worth a look"):
    return {
        "ip": ip, "port": port, "input_hash": "deadbeef",
        "llm": {
            "is_plausibly_mcp": is_plausibly_mcp,
            "relevance_reason": "leaked mcp-session-id header",
            "priority": priority,
            "one_line_verdict": one_line_verdict,
        },
    }


def _seed(ip, port, observed_at):
    return {"ip": ip, "port": port, "hostnames": [], "ssl": {},
            "baseline_evidence": "medium: banner session-id leak",
            "observed_at": observed_at, "meta": {}}


def _setup(tmp_path, state, captures=(), verdicts=(), llm_records=(), seed=()):
    state_path = tmp_path / "03_state.json"
    captures_path = tmp_path / "02_captures.jsonl"
    verdicts_path = tmp_path / "04_verdicts.json"
    llm_path = tmp_path / "05_llm.json"
    seed_path = tmp_path / "01_seed.json"

    write_stage(str(state_path), state)
    for c in captures:
        append_jsonl(str(captures_path), c)
    write_stage(str(verdicts_path), list(verdicts))
    write_stage(str(llm_path), list(llm_records))
    write_stage(str(seed_path), list(seed))

    return state_path, captures_path, verdicts_path, llm_path, seed_path


def _run(tmp_path, state_path, captures_path, verdicts_path, llm_path, seed_path,
          now_fn=None):
    output_path = tmp_path / "candidates.json"
    csv_path = tmp_path / "candidates.csv"
    result = s6_output.run(
        state_path=str(state_path), verdicts_path=str(verdicts_path),
        llm_path=str(llm_path), seed_path=str(seed_path),
        captures_path=str(captures_path), output_path=str(output_path),
        csv_path=str(csv_path), contact="you@example.org", now_fn=now_fn,
    )
    return output_path, csv_path, result


def test_output_has_run_header_with_funnel_and_one_record_per_target(tmp_path):
    state = [
        _state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"]),
        _state("10.0.0.2", 443, "ALIVE_MCP", ["up.example.com"]),
    ]
    captures = [
        _capture("10.0.0.1", 443, "ghost.example.com", "2026-01-01T00:00:00+00:00"),
        _capture("10.0.0.2", 443, "up.example.com", "2026-01-01T00:00:01+00:00"),
    ]
    verdicts = [_verdict("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"], True,
                         method="RDAP_UNREGISTERED", confidence="high")]
    llm_records = [_llm("10.0.0.1", 443), _llm("10.0.0.2", 443)]

    paths = _setup(tmp_path, state, captures, verdicts, llm_records)
    output_path, _csv_path, result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert on_disk == result
    header = on_disk["header"]
    assert header["funnel"]["targets_classified"] == 2
    assert header["funnel"]["dark_candidates"] == 1
    assert header["funnel"]["takeoverable"] == 1
    assert len(on_disk["candidates"]) == 2


def test_alive_mcp_target_is_tracked_not_dropped(tmp_path):
    state = [_state("10.0.0.2", 443, "ALIVE_MCP", ["up.example.com"])]
    paths = _setup(tmp_path, state)
    output_path, _csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert len(on_disk["candidates"]) == 1
    candidate = on_disk["candidates"][0]
    assert candidate["resolution_status"] == "ALIVE_MCP"
    assert candidate["verdict"] is None


def test_csv_has_no_duplicate_targets_and_every_row_has_resolution_status(tmp_path):
    state = [
        _state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"]),
        _state("10.0.0.2", 443, "ALIVE_MCP", ["up.example.com"]),
        _state("10.0.0.3", 443, "DEAD_A_RECORD", ["dead.example.com"]),
    ]
    verdicts = [
        _verdict("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"], True,
                  method="RDAP_UNREGISTERED", confidence="high"),
        _verdict("10.0.0.3", 443, "DEAD_A_RECORD", ["dead.example.com"], False),
    ]
    paths = _setup(tmp_path, state, verdicts=verdicts)
    _output_path, csv_path, _result = _run(tmp_path, *paths)

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 3
    targets = [r["target"] for r in rows]
    assert len(targets) == len(set(targets))
    assert all(r["resolution_status"] for r in rows)


def test_dark_takeoverable_candidates_sort_first(tmp_path):
    state = [
        _state("10.0.0.2", 443, "ALIVE_MCP", ["up.example.com"]),
        _state("10.0.0.3", 443, "DEAD_A_RECORD", ["dead.example.com"]),
        _state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"]),
    ]
    verdicts = [
        _verdict("10.0.0.3", 443, "DEAD_A_RECORD", ["dead.example.com"], False),
        _verdict("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"], True,
                  method="RDAP_UNREGISTERED", confidence="high"),
    ]
    paths = _setup(tmp_path, state, verdicts=verdicts)
    output_path, _csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    first = on_disk["candidates"][0]
    assert first["target"] == "10.0.0.1:443"
    assert first["verdict"]["takeoverable"] is True


def test_days_since_last_seen_uses_the_shodan_observation_timestamp(tmp_path):
    state = [_state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"])]
    seed = [_seed("10.0.0.1", 443, "2026-07-03T00:00:00+00:00")]
    paths = _setup(tmp_path, state, seed=seed)

    fixed_now = lambda: datetime(2026, 8, 2, tzinfo=timezone.utc)
    output_path, csv_path, _result = _run(tmp_path, *paths, now_fn=fixed_now)

    on_disk = read_stage(str(output_path))
    candidate = on_disk["candidates"][0]
    assert candidate["days_since_last_seen"] == 30

    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["days_since_last_seen"] == "30"


def test_darkness_age_never_exceeds_the_seed_observation_window(tmp_path):
    state = [
        _state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"]),
        _state("10.0.0.2", 443, "DEAD_A_RECORD", ["dead.example.com"]),
    ]
    seed = [
        _seed("10.0.0.1", 443, "2026-07-03T00:00:00+00:00"),
        _seed("10.0.0.2", 443, "2026-08-02T00:00:00+00:00"),
    ]
    paths = _setup(tmp_path, state, seed=seed)

    fixed_now = lambda: datetime(2026, 8, 2, tzinfo=timezone.utc)
    output_path, _csv_path, _result = _run(tmp_path, *paths, now_fn=fixed_now)

    on_disk = read_stage(str(output_path))
    window = on_disk["header"]["seed_observation_window"]
    assert window == {
        "min_observed_at": "2026-07-03T00:00:00+00:00",
        "max_observed_at": "2026-08-02T00:00:00+00:00",
    }
    ages = [c["days_since_last_seen"] for c in on_disk["candidates"]]
    # no candidate's darkness age can exceed how wide the seed's own
    # observation window is - the window bounds the honest claim.
    window_days = 30
    assert all(age <= window_days for age in ages)


def test_no_seed_record_means_no_darkness_age_fabricated(tmp_path):
    state = [_state("10.0.0.1", 443, "NO_DNS", ["ghost.example.com"])]
    paths = _setup(tmp_path, state)

    output_path, csv_path, _result = _run(tmp_path, *paths)

    on_disk = read_stage(str(output_path))
    assert on_disk["candidates"][0]["days_since_last_seen"] is None
    with open(csv_path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["days_since_last_seen"] == ""
