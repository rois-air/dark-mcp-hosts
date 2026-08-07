"""Stage 6: final output - join 03/04/05 into one record per target.

Purely a join over already-computed stage files - no network. A target's
observed_at is the evidence time (the latest capture actually seen for it),
never the moment this stage happens to run, so a candidate's age reflects
when it was probed, not when someone last regenerated the report.

Live targets (ALIVE_MCP, ALIVE_NOT_MCP) are carried through untouched
(verdict/llm may be null) rather than dropped, so a later run can tell
whether a live target has since gone dark.
"""
import csv
import os

from .. import config
from ..util_io import read_jsonl, read_stage, write_stage

TOOL_VERSION = "1.0.0"

CSV_FIELDS = [
    "target", "ip", "port", "hosts", "resolution_status", "judged_host",
    "verdict_takeoverable", "verdict_method", "verdict_platform", "verdict_confidence",
    "llm_is_plausibly_mcp", "llm_priority", "llm_one_line_verdict",
    "observed_at",
]


def _read_stage_or_empty(path):
    return read_stage(path) if os.path.exists(path) else []


def _latest_observed_at(captures_path):
    """(ip, port) -> latest capture's observed_at - the evidence time."""
    latest = {}
    for c in read_jsonl(captures_path):
        key = (c["ip"], c["port"])
        if key not in latest or c["observed_at"] > latest[key]:
            latest[key] = c["observed_at"]
    return latest


def _pick_representative(verdict_recs):
    """A target may carry several per-host verdicts now (one per dark name). The
    representative is the first takeoverable one, else the first — so a live IP
    that harbours a takeoverable dark vhost still reads as takeoverable."""
    if not verdict_recs:
        return None
    takeover = [vr for vr in verdict_recs if vr["verdict"]["takeoverable"]]
    return (takeover or verdict_recs)[0]


def _build_candidate(record, verdict_recs, llm_rec, observed_at):
    ip, port = record["ip"], record["port"]
    rep = _pick_representative(verdict_recs)
    return {
        "target": f"{ip}:{port}",
        "ip": ip,
        "port": port,
        "hosts": record.get("evidence", {}).get("hosts") or [],
        "dark_hosts": record.get("dark_hosts") or [],
        "resolution_status": record["resolution_status"],
        "evidence": record.get("evidence"),
        "verdict": rep["verdict"] if rep else None,
        "judged_host": rep.get("judged_host") if rep else None,
        "takeover_verdicts": [
            {"host": vr.get("judged_host"), "verdict": vr["verdict"]}
            for vr in verdict_recs if vr["verdict"]["takeoverable"]
        ],
        "llm": llm_rec["llm"] if llm_rec else None,
        "observed_at": observed_at,
    }


def _sort_key(candidate):
    verdict = candidate["verdict"]
    takeoverable = bool(verdict and verdict["takeoverable"])
    return (not takeoverable, candidate["target"])


def _csv_row(candidate):
    verdict = candidate["verdict"] or {}
    llm = candidate["llm"] or {}
    return {
        "target": candidate["target"],
        "ip": candidate["ip"],
        "port": candidate["port"],
        "hosts": ";".join(candidate["hosts"]),
        "resolution_status": candidate["resolution_status"],
        "judged_host": candidate.get("judged_host") or "",
        "verdict_takeoverable": verdict.get("takeoverable", ""),
        "verdict_method": verdict.get("method", ""),
        "verdict_platform": verdict.get("platform", ""),
        "verdict_confidence": verdict.get("confidence", ""),
        "llm_is_plausibly_mcp": llm.get("is_plausibly_mcp", ""),
        "llm_priority": llm.get("priority", ""),
        "llm_one_line_verdict": llm.get("one_line_verdict", ""),
        "observed_at": candidate["observed_at"] or "",
    }


def run(state_path=None, verdicts_path=None, llm_path=None, seed_path=None,
        captures_path=None, output_path=None, csv_path=None, contact=None,
        stage_timings=None):
    state_path = state_path or config.STAGE_FILES["03"]
    verdicts_path = verdicts_path or config.STAGE_FILES["04"]
    llm_path = llm_path or config.STAGE_FILES["05"]
    seed_path = seed_path or config.STAGE_FILES["01"]
    captures_path = captures_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["06"]
    csv_path = csv_path or os.path.splitext(output_path)[0] + ".csv"

    state = _read_stage_or_empty(state_path)
    seed = _read_stage_or_empty(seed_path)
    verdicts = _read_stage_or_empty(verdicts_path)
    llm_records = _read_stage_or_empty(llm_path)

    verdicts_by_target = {}
    for r in verdicts:
        verdicts_by_target.setdefault((r["ip"], r["port"]), []).append(r)
    llm_by_target = {(r["ip"], r["port"]): r for r in llm_records}
    observed_at_by_target = _latest_observed_at(captures_path)

    candidates = [
        _build_candidate(
            record,
            verdicts_by_target.get((record["ip"], record["port"]), []),
            llm_by_target.get((record["ip"], record["port"])),
            observed_at_by_target.get((record["ip"], record["port"])),
        )
        for record in state
    ]
    candidates.sort(key=_sort_key)

    header = {
        "tool_version": TOOL_VERSION,
        "config": {
            "contact": contact,
            "http_rate_limit": config.HTTP_RATE_LIMIT,
            "per_host_delay": config.PER_HOST_DELAY,
        },
        "funnel": {
            "seed_targets": len(seed),
            "captures": len(read_jsonl(captures_path)),
            "targets_classified": len(state),
            "dark_candidates": len(verdicts),
            "llm_judged": len(llm_records),
            "takeoverable": sum(
                1 for r in verdicts if r["verdict"]["takeoverable"]
            ),
        },
        "stage_timings": stage_timings or {},
    }

    write_stage(output_path, {"header": header, "candidates": candidates})

    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in candidates:
            writer.writerow(_csv_row(candidate))

    return {"header": header, "candidates": candidates}
