import csv
import json
import subprocess

import httpx
import pytest

from darkhosts import cli, config
from darkhosts.util_io import append_jsonl, read_stage, write_stage

CONTACT = "you@example.org"


def _patch_stage_files(monkeypatch, tmp_path):
    for key, name in [
        ("01", "01_seed.json"), ("02", "02_captures.jsonl"), ("03", "03_state.json"),
        ("04", "04_verdicts.json"), ("05", "05_llm.json"), ("06", "out/candidates.json"),
    ]:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        monkeypatch.setitem(config.STAGE_FILES, key, str(path))


def _spy_stage_runs(monkeypatch):
    calls = []
    for n, mod in [(1, cli.s1_seed), (2, cli.s2_probe), (3, cli.s3_classify),
                   (4, cli.s4_takeover), (5, cli.s5_llm), (6, cli.s6_output)]:
        def make(n):
            def fake_run(*args, **kwargs):
                calls.append(n)
            return fake_run
        monkeypatch.setattr(mod, "run", make(n))
    return calls


def test_dry_run_produces_output_offline(monkeypatch, tmp_path):
    _patch_stage_files(monkeypatch, tmp_path)

    def _boom_client_init(*a, **k):
        raise AssertionError("dry-run must never construct a real httpx.AsyncClient")

    def _boom_subprocess(*a, **k):
        raise AssertionError("dry-run must never spawn a subprocess")

    monkeypatch.setattr(httpx, "AsyncClient", _boom_client_init)
    monkeypatch.setattr(subprocess, "run", _boom_subprocess)

    cli.main(["--dry-run"])

    candidates = read_stage(config.STAGE_FILES["06"])
    assert "header" in candidates
    assert len(candidates["candidates"]) == 2
    statuses = {c["resolution_status"] for c in candidates["candidates"]}
    assert "ALIVE_MCP" in statuses
    assert "DANGLING_CNAME" in statuses

    csv_path = config.STAGE_FILES["06"].replace(".json", ".csv")
    with open(csv_path) as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2
    targets = [r["target"] for r in rows]
    assert len(targets) == len(set(targets))
    assert all(r["resolution_status"] for r in rows)

    dark_row = next(r for r in rows if r["resolution_status"] == "DANGLING_CNAME")
    assert dark_row["verdict_takeoverable"] == "True"
    assert dark_row["llm_priority"] == "high"


def test_missing_contact_on_live_stage_errors_before_any_run(monkeypatch, tmp_path, capsys):
    _patch_stage_files(monkeypatch, tmp_path)
    calls = _spy_stage_runs(monkeypatch)

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--seed", str(tmp_path / "whatever.json.gz")])

    assert exc_info.value.code == 2
    assert "contact" in capsys.readouterr().err.lower()
    assert calls == []


def test_resume_starts_at_first_missing_stage(monkeypatch, tmp_path):
    _patch_stage_files(monkeypatch, tmp_path)
    write_stage(config.STAGE_FILES["01"], [])
    append_jsonl(config.STAGE_FILES["02"], {"ip": "1.2.3.4"})
    write_stage(config.STAGE_FILES["03"], [])
    calls = _spy_stage_runs(monkeypatch)

    cli.main(["--contact", CONTACT])

    assert calls == [4, 5, 6]


def test_only_stage_runs_exactly_that_stage(monkeypatch, tmp_path):
    _patch_stage_files(monkeypatch, tmp_path)
    calls = _spy_stage_runs(monkeypatch)

    cli.main(["--only-stage", "3", "--contact", CONTACT])

    assert calls == [3]


def test_drop_honeypots_defaults_on_and_no_drop_honeypots_disables_it(monkeypatch, tmp_path):
    _patch_stage_files(monkeypatch, tmp_path)
    seen_kwargs = []
    monkeypatch.setattr(
        cli.s1_seed, "run",
        lambda *a, **kw: seen_kwargs.append(kw.get("drop_honeypots")),
    )
    seed_path = str(tmp_path / "seed.json.gz")

    cli.main(["--only-stage", "1", "--seed", seed_path])
    cli.main(["--only-stage", "1", "--seed", seed_path, "--no-drop-honeypots"])

    assert seen_kwargs == [True, False]
