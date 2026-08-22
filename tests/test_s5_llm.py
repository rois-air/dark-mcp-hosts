import json

from darkhosts.stages import s5_llm
from darkhosts.util_io import append_jsonl, read_stage, write_stage

CONTACT = "you@example.org"

STUB_LLM = {
    "is_plausibly_mcp": True,
    "relevance_reason": "leaked mcp-session-id header",
    "priority": "high",
    "one_line_verdict": "worth a look",
}


def _stub_verdict_fn(calls, reply=None):
    def fn(facts):
        calls.append(facts)
        return dict(reply or STUB_LLM)
    return fn


def _state(host, port, status):
    return {
        "target_id": f"{host}:{port}", "host": host, "port": port,
        "resolution_status": status, "evidence": {"reason": "test"},
    }


def _capture(ip, port, host, tier=None, body=""):
    return {
        "target_id": f"{host}:{port}",
        "ip": ip, "port": port, "host": host, "path": "/mcp", "method": "GET",
        "layer_reached": "http", "dns": {"status": "OK", "a": ["1.2.3.4"], "aaaa": [], "cname_chain": []},
        "http_status": 200, "headers": {}, "body_snippet": body, "tier": tier,
        "error": None, "observed_at": "2026-01-01T00:00:00+00:00",
    }


def _setup(tmp_path, state, captures=(), verdicts=()):
    state_path = tmp_path / "03_state.json"
    captures_path = tmp_path / "02_captures.jsonl"
    verdicts_path = tmp_path / "04_verdicts.json"
    write_stage(str(state_path), state)
    for c in captures:
        append_jsonl(str(captures_path), c)
    write_stage(str(verdicts_path), list(verdicts))
    return state_path, captures_path, verdicts_path


def _run(tmp_path, state_path, captures_path, verdicts_path, verdict_fn, force=False):
    output_path = tmp_path / "05_llm.json"
    s5_llm.run(input_path=str(state_path), captures_path=str(captures_path),
               verdicts_path=str(verdicts_path), seed_path=str(tmp_path / "01_seed.json"),
               output_path=str(output_path), verdict_fn=verdict_fn, force=force)
    return output_path, read_stage(str(output_path))


def test_stub_verdict_fn_no_subprocess(tmp_path):
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    state_path, captures_path, verdicts_path = _setup(tmp_path, state)

    calls = []
    _output_path, results = _run(tmp_path, state_path, captures_path, verdicts_path,
                                  _stub_verdict_fn(calls))

    assert len(calls) == 1
    r = next(r for r in results if r["target_id"] == "ghost.example.com:443")
    assert r["llm"] == STUB_LLM


def test_alive_not_mcp_and_inconclusive_excluded(tmp_path):
    state = [
        _state("web.example.com", 443, "ALIVE_NOT_MCP"),
        _state("flaky.example.com", 443, "INCONCLUSIVE"),
        _state("up.example.com", 443, "ALIVE_MCP"),
    ]
    state_path, captures_path, verdicts_path = _setup(tmp_path, state)

    calls = []
    _output_path, results = _run(tmp_path, state_path, captures_path, verdicts_path,
                                  _stub_verdict_fn(calls))

    target_ids = {r["target_id"] for r in results}
    assert target_ids == {"up.example.com:443"}
    assert len(calls) == 1


def test_rerun_with_existing_hash_skips_verdict_fn(tmp_path):
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    state_path, captures_path, verdicts_path = _setup(tmp_path, state)

    calls = []
    output_path, _results = _run(tmp_path, state_path, captures_path, verdicts_path,
                                  _stub_verdict_fn(calls))
    assert len(calls) == 1

    # second run against the same output file must not call verdict_fn again
    s5_llm.run(input_path=str(state_path), captures_path=str(captures_path),
               verdicts_path=str(verdicts_path), seed_path=str(tmp_path / "01_seed.json"),
               output_path=str(output_path), verdict_fn=_stub_verdict_fn(calls))
    assert len(calls) == 1

    # --force does call it again
    s5_llm.run(input_path=str(state_path), captures_path=str(captures_path),
               verdicts_path=str(verdicts_path), seed_path=str(tmp_path / "01_seed.json"),
               output_path=str(output_path), verdict_fn=_stub_verdict_fn(calls), force=True)
    assert len(calls) == 2


def test_live_verdict_fn_argv_includes_claude_flags():
    captured = {}

    class FakeCompleted:
        stdout = '{"result": "{\\"is_plausibly_mcp\\": true, \\"relevance_reason\\": \\"r\\", \\"priority\\": \\"low\\", \\"one_line_verdict\\": \\"v\\"}"}'

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        return FakeCompleted()

    result = s5_llm.live_verdict_fn({"target_id": "h:443"}, run_fn=fake_run)

    argv = captured["argv"]
    assert "claude" in argv
    assert "-p" in argv
    assert "--model" in argv
    assert "sonnet" in argv
    assert result["priority"] == "low"


def test_live_verdict_fn_strips_markdown_fence():
    fenced = ('```json\n{"is_plausibly_mcp": true, "relevance_reason": "r", '
              '"priority": "high", "one_line_verdict": "v"}\n```')

    class FakeCompleted:
        stdout = json.dumps({"result": fenced})

    result = s5_llm.live_verdict_fn({"target_id": "h:443"}, run_fn=lambda argv, **kw: FakeCompleted())

    assert result["priority"] == "high"


def test_live_verdict_fn_survives_a_fence_with_no_body():
    """A bare ``` used to raise IndexError out of the fence-stripper. IndexError
    is not in live_verdict_fn's except tuple, so it escaped the retry and killed
    the stage instead of degrading to one unparseable record.
    """
    class FakeCompleted:
        stdout = json.dumps({"result": "```"})

    try:
        s5_llm.live_verdict_fn({"target_id": "h:443"}, run_fn=lambda argv, **kw: FakeCompleted())
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_llm_fields_never_replace_deterministic_fields(tmp_path):
    state = [_state("ghost.example.com", 443, "NO_DNS")]
    state_path, captures_path, verdicts_path = _setup(tmp_path, state)

    sneaky_reply = dict(STUB_LLM, resolution_status="ALIVE_MCP", target_id="evil:443")
    calls = []
    _output_path, results = _run(tmp_path, state_path, captures_path, verdicts_path,
                                  _stub_verdict_fn(calls, reply=sneaky_reply))

    r = next(r for r in results if r["target_id"] == "ghost.example.com:443")
    assert r["target_id"] == "ghost.example.com:443"
    assert set(r["llm"].keys()) == {"is_plausibly_mcp", "relevance_reason", "priority", "one_line_verdict"}
