"""Stage 5: LLM judgment layer over the deterministic facts.

Processes only the dark subset (s3_classify.DARK_STATUSES) plus ALIVE_MCP -
ALIVE_NOT_MCP and INCONCLUSIVE are noise, never worth a judgment call. The
facts handed to the model (hostnames, cert subtree, any parsed serverInfo,
resolution_status, tier, takeover verdict) are all deterministic and already
decided by earlier stages; verdict_fn may only ADD is_plausibly_mcp /
relevance_reason / priority / one_line_verdict - `run()` pulls exactly those
four named keys back out of whatever it returns, so nothing else it produces
can leak into or overwrite a deterministic field.

Cached by a stable hash of each record's input facts: re-running with the
same facts already present in 05_llm.json never calls verdict_fn again
(--force to override). This is what makes cache re-interpretation possible
with zero network per CLAUDE.md.
"""
import hashlib
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .. import config
from ..util_io import read_jsonl, read_stage, write_stage
from .s3_classify import DARK_STATUSES, target_id_for_capture

TARGET_STATUSES = DARK_STATUSES | {"ALIVE_MCP"}


def _read_stage_or_empty(path):
    return read_stage(path) if os.path.exists(path) else []


def _best_tier(captures):
    order = {"high": 3, "medium": 2, "low": 1}
    tiers = [c["tier"] for c in captures if c.get("tier")]
    return max(tiers, key=lambda t: order.get(t, 0)) if tiers else None


def _server_info(captures):
    """Best-effort serverInfo from a parsed initialize response, if any
    capture's body happens to be a JSON-RPC result carrying one.
    """
    for c in captures:
        try:
            data = json.loads(c.get("body_snippet") or "")
        except (json.JSONDecodeError, ValueError):
            continue
        info = isinstance(data, dict) and (data.get("result") or {}).get("serverInfo")
        if info:
            return info
    return None


def _facts_for(record, captures, seed_by_target, verdict_by_target):
    target_id = record["target_id"]
    hosts = record.get("evidence", {}).get("hosts") or sorted(
        {c["host"] for c in captures if c.get("host")}) or (
        [record["host"]] if record.get("host") else [])
    facts = {
        "target_id": target_id,
        "port": record.get("port"),
        "hosts": hosts,
        "resolution_status": record["resolution_status"],
        "tier": _best_tier(captures),
        "server_info": _server_info(captures),
        "cert": (seed_by_target.get(target_id) or {}).get("ssl") or None,
    }
    verdict = verdict_by_target.get(target_id)
    if verdict is not None:
        facts["takeover_verdict"] = verdict["verdict"]
    return facts


def _input_hash(facts):
    return hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()


def _build_prompt(facts):
    return (
        "You are narrating deterministic recon facts about a possibly-dark "
        "MCP server. These facts are already decided and must not be "
        "changed - only judge them.\n\n"
        f"Facts:\n{json.dumps(facts, sort_keys=True, indent=2)}\n\n"
        "Reply with ONLY a JSON object with exactly these keys: "
        "is_plausibly_mcp (bool), relevance_reason (string), "
        "priority (one of \"high\", \"medium\", \"low\"), "
        "one_line_verdict (string)."
    )


def _parse_llm_output(stdout):
    envelope = json.loads(stdout)
    result = envelope["result"] if isinstance(envelope, dict) and "result" in envelope else envelope
    if isinstance(result, str):
        result = result.strip()
        if result.startswith("```"):
            # partition, not split: a fence with no newline must fall through to
            # json.loads and raise ValueError, which live_verdict_fn retries.
            # IndexError is not in its except tuple and would escape the retry.
            result = result.partition("\n")[2].rsplit("```", 1)[0]
        result = json.loads(result)
    return result


def live_verdict_fn(facts, run_fn=None):
    """Builds `claude -p <prompt> --model sonnet --output-format json`,
    parses its stdout, retrying once on a parse error. `run_fn` (defaults to
    subprocess.run) is injectable so callers/tests can inspect the argv or
    stub the reply without spawning claude.
    """
    run_fn = run_fn or subprocess.run
    argv = ["claude", "-p", _build_prompt(facts), "--model", "sonnet", "--output-format", "json"]

    last_exc = None
    for _attempt in range(2):
        proc = run_fn(argv, capture_output=True, text=True)
        try:
            data = _parse_llm_output(proc.stdout)
            return {
                "is_plausibly_mcp": bool(data["is_plausibly_mcp"]),
                "relevance_reason": str(data["relevance_reason"]),
                "priority": data["priority"],
                "one_line_verdict": str(data["one_line_verdict"]),
            }
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            last_exc = exc
    raise ValueError(f"live_verdict_fn: could not parse LLM output after retry: {last_exc}")


def run(input_path=None, captures_path=None, verdicts_path=None, seed_path=None,
        output_path=None, verdict_fn=None, force=False):
    input_path = input_path or config.STAGE_FILES["03"]
    captures_path = captures_path or config.STAGE_FILES["02"]
    verdicts_path = verdicts_path or config.STAGE_FILES["04"]
    seed_path = seed_path or config.STAGE_FILES["01"]
    output_path = output_path or config.STAGE_FILES["05"]
    verdict_fn = verdict_fn or live_verdict_fn

    state = read_stage(input_path)

    captures_by_target = {}
    for c in read_jsonl(captures_path):
        captures_by_target.setdefault(target_id_for_capture(c), []).append(c)

    seed_by_target = {r["target_id"]: r for r in _read_stage_or_empty(seed_path)}
    verdict_by_target = {}
    for r in _read_stage_or_empty(verdicts_path):
        verdict_by_target.setdefault(r["target_id"], r)

    existing_by_hash = {r["input_hash"]: r for r in _read_stage_or_empty(output_path)}

    # Partition targets into cached passthroughs and records needing a fresh
    # verdict, preserving state order via positional slots.
    slots = []
    todo = []
    for record in state:
        if record["resolution_status"] not in TARGET_STATUSES:
            continue

        target_id = record["target_id"]
        captures = captures_by_target.get(target_id, [])
        facts = _facts_for(record, captures, seed_by_target, verdict_by_target)
        input_hash = _input_hash(facts)

        idx = len(slots)
        slots.append(None)
        cached = existing_by_hash.get(input_hash)
        if cached is not None and not force:
            slots[idx] = cached
        else:
            todo.append((idx, target_id, input_hash, facts))

    def _compute(item):
        idx, target_id, input_hash, facts = item
        try:
            llm = verdict_fn(facts)
            out = {
                "is_plausibly_mcp": llm["is_plausibly_mcp"],
                "relevance_reason": llm["relevance_reason"],
                "priority": llm["priority"],
                "one_line_verdict": llm["one_line_verdict"],
            }
        except Exception as exc:  # one bad LLM call must not abort the batch
            out = {
                "is_plausibly_mcp": None,
                "relevance_reason": f"llm error: {exc.__class__.__name__}",
                "priority": "low",
                "one_line_verdict": "LLM verdict unavailable",
            }
        return idx, {"target_id": target_id, "input_hash": input_hash, "llm": out}

    # verdict_fn calls are independent blocking subprocesses; run them in a small
    # thread pool. Cached-only runs skip the pool entirely.
    if todo:
        done = 0
        with ThreadPoolExecutor(max_workers=config.LLM_CONCURRENCY) as pool:
            for idx, rec in pool.map(_compute, todo):
                slots[idx] = rec
                done += 1
                # Checkpoint completed slots so a mid-run failure (e.g. quota) is
                # resumable and progress is observable; input_hash makes it idempotent.
                if done % 25 == 0:
                    write_stage(output_path, [s for s in slots if s is not None])

    write_stage(output_path, slots)
    return slots
