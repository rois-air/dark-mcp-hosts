"""Stage 6: final output - join 03/04/05 into one record per target.

Purely a join over already-computed stage files - no network. A target's
observed_at is the evidence time (the latest capture actually seen for it),
never the moment this stage happens to run, so a candidate's age reflects
when it was probed, not when someone last regenerated the report.

Live targets (ALIVE_MCP, ALIVE_NOT_MCP) are carried through untouched
(verdict/llm may be null) rather than dropped, so a later run can tell
whether a live target has since gone dark.

days_since_last_seen is a separate clock from observed_at: it measures how
long ago the seed source last saw the host (the seed's sources[].observed_at),
not how long ago this pipeline last probed it. Each source has its OWN refresh
cycle - see seed_observation_window in the run header, reported PER SOURCE
NAME (T25) rather than as one min/max spanning every source - so a mixed
Shodan+Censys seed can never be read as if Censys's window were bounded by
Shodan's, or vice versa.

T16: joins are keyed on target_id (authority:port), not (ip, port) - see
darkhosts.adapters. The CSV/candidate `ip` column is best-effort, informational
only (the seed's first recorded connect_ips entry, or blank for a name-only
target with none on record) - target_id is the real identity from here on.
"""
import csv
import os
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .. import config
from ..util_io import read_jsonl, read_stage, write_stage
from .s3_classify import MCP_POSITIVE_STATES
from .s4_takeover import is_claim

TOOL_VERSION = "1.0.0"

CSV_FIELDS = [
    "target", "ip", "port", "hosts", "resolution_status", "judged_host",
    "verdict_served", "verdict_claimable_grade", "verdict_claimable_via",
    "verdict_method", "verdict_platform", "verdict_confidence",
    # review and the RDAP lifecycle were written faithfully into the JSON and
    # read by nothing. The CSV is the file a human opens, so a row flagged for
    # review that never appears in it has been recorded, not surfaced - and a
    # domain in redemption is time-limited by definition.
    "verdict_review", "verdict_reason", "rdap_status", "rdap_pending_release", "rdap_pending_release_reasons",
    # Cross-stage guard (see _contradictions): a row here means two stages
    # made claims that cannot both be true. Empty on a healthy run.
    "contradictions",
    "llm_is_plausibly_mcp", "llm_priority", "llm_one_line_verdict",
    "protocol_version", "protocol_version_source",
    "observed_at", "days_since_last_seen",
]


def _default_now():
    return datetime.now(timezone.utc)


def _parse_ts(ts):
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _sources_observed_at(seed_record):
    """Latest observed_at across a target's sources list - only Shodan
    currently stamps one, but this stays correct if a future source does too."""
    timestamps = sorted(filter(None, (s.get("observed_at") for s in seed_record.get("sources", []))))
    return timestamps[-1] if timestamps else None


def _seed_observed_at_by_target(seed):
    return {r["target_id"]: _sources_observed_at(r) for r in seed}


def _seed_observation_window_by_source(seed):
    """Per-SOURCE min/max observed_at, keyed by source name.

    T25: a merged seed has one window per source, not one spanning all of
    them - Censys's own refresh cycle bounds Censys-seeded darkness claims,
    Shodan's bounds Shodan's, and a single pooled min/max would let either
    source's claim quietly borrow the other's (wider or narrower) window.
    `_sources_observed_at` still takes the latest timestamp ACROSS a single
    record's sources - that per-record choice is unchanged; this only changes
    how the run-wide window is reported."""
    timestamps_by_source = defaultdict(list)
    for r in seed:
        for s in r.get("sources", []):
            name = s.get("source")
            ts = s.get("observed_at")
            if name and ts:
                timestamps_by_source[name].append(ts)
    return {
        name: {"min_observed_at": min(timestamps), "max_observed_at": max(timestamps)}
        for name, timestamps in sorted(timestamps_by_source.items())
    }


def _read_stage_or_empty(path):
    return read_stage(path) if os.path.exists(path) else []


def _latest_observed_at(captures_path):
    """target_id -> latest capture's observed_at - the evidence time."""
    from .s3_classify import target_id_for_capture
    latest = {}
    for c in read_jsonl(captures_path):
        key = target_id_for_capture(c)
        if key not in latest or c["observed_at"] > latest[key]:
            latest[key] = c["observed_at"]
    return latest


def _pick_representative(verdict_recs):
    """A target may carry several per-host verdicts now (one per dark name). The
    representative is the first publishable one, else the first — so a live IP
    that harbours a claimable dark vhost still reads as a finding."""
    if not verdict_recs:
        return None
    takeover = [vr for vr in verdict_recs if is_claim(vr["verdict"])]
    return (takeover or verdict_recs)[0]


def _days_since_last_seen(seed_observed_at, now):
    dt = _parse_ts(seed_observed_at)
    if dt is None:
        return None
    return (now - dt).days


def _candidate_ip(seed_record):
    connect_ips = (seed_record or {}).get("connect_ips") or []
    return connect_ips[0] if connect_ips else ""


# Stage 3 asks "did a server answer on this name?" and stage 4 asks "is this
# slot claimable?". Neither can see the other's answer, so a pair that cannot
# both be true - a completed MCP handshake on a slot reported as free - is
# invisible inside either stage. This join is the only place both are in hand.
#
# Reported, never repaired. A guard that quietly rewrote the verdict would hide
# the bug it exists to find; the point is that a contradiction is a defect in
# the pipeline, not a row to be cleaned up.

# The positive states that REQUIRE an HTTP response, so they cannot coexist
# with a dark target. MCP_ENDPOINT_PROBE_FAILED and MCP_PRESENT_UNREACHED are
# positive evidence WITHOUT a reply, so they legitimately can.
MCP_SERVED_STATES = MCP_POSITIVE_STATES - {
    "MCP_ENDPOINT_PROBE_FAILED", "MCP_PRESENT_UNREACHED"}

DARK_STATUSES = {"NO_DNS", "DEAD_A_RECORD", "DANGLING_CNAME", "INCONCLUSIVE"}


def _sibling_disagreements(verdicts):
    """Hosts whose verdict rows disagree with each other outside target_id and
    checked_at - e.g. the T29 race shape, where two concurrent RDAP lookups for
    the same name recorded two different answers on two different target_ids
    (same host, different port). Each row can be internally consistent and
    still contradict its sibling; that pair is invisible to any check that
    only looks at one row (or one target) at a time."""
    by_host = defaultdict(list)
    for v in verdicts:
        host = v.get("host")
        if host:
            by_host[host].append(v)
    disagreeing = set()
    for host, rows in by_host.items():
        if len(rows) < 2:
            continue
        normalized = [{k: val for k, val in row.items() if k not in ("target_id", "checked_at")}
                      for row in rows]
        if any(n != normalized[0] for n in normalized[1:]):
            disagreeing.add(host)
    return disagreeing


def _contradictions(candidate, all_verdicts=None, sibling_disagreement=False):
    """Names of cross-stage claims that cannot both be true. Sorted, deduped."""
    found = []
    served = candidate.get("mcp_state") in MCP_SERVED_STATES
    # A dark name on a live IP is the legitimate version of this shape: the
    # target answered, but not on the name being judged. Only a judged host
    # that is NOT dark contradicts the handshake.
    dark_names = {d["host"] for d in candidate.get("dark_hosts") or []}
    for entry in candidate["takeover_verdicts"]:
        verdict = entry["verdict"]
        if served and entry["host"] not in dark_names:
            found.append("mcp_served_but_slot_claimable")
        if verdict.get("review"):
            found.append("takeoverable_and_review")
    # The waiting room: `takeover_verdicts` only holds publishable rows, so a
    # row stage 4 sent to human review that is NOT publishable is
    # invisible to the loop above even though a served MCP state contradicts
    # it exactly the same way (nobody puts authentication in front of a
    # vacant slot).
    for entry in all_verdicts or []:
        verdict = entry["verdict"]
        if (served and entry["host"] not in dark_names
                and verdict.get("review") and not is_claim(verdict)):
            found.append("mcp_served_but_review_pending")
    if sibling_disagreement:
        found.append("sibling_verdict_disagreement")
    if served and candidate["resolution_status"] in DARK_STATUSES:
        found.append("mcp_served_but_target_dark")
    return sorted(set(found))


def _build_candidate(record, verdict_recs, llm_rec, seed_record, observed_at, now,
                      disagreeing_hosts=None):
    target_id = record["target_id"]
    rep = _pick_representative(verdict_recs)
    seed_observed_at = _sources_observed_at(seed_record) if seed_record else None
    hosts = record.get("evidence", {}).get("hosts") or (
        [record["host"]] if record.get("host") else [])
    candidate = {
        "target": target_id,
        "ip": _candidate_ip(seed_record),
        "port": record.get("port"),
        "hosts": hosts,
        "dark_hosts": record.get("dark_hosts") or [],
        "resolution_status": record["resolution_status"],
        "liveness": record.get("liveness"),
        "mcp_state": record.get("mcp_state"),
        "protocol_version": record.get("protocol_version"),
        # "handshake" | "response_header" | "discover" (T18). Deliberately not
        # whitelisted anywhere - carried through verbatim and only displayed.
        "protocol_version_source": record.get("protocol_version_source"),
        # T18: the modern era reports a LIST of supported revisions instead of
        # one negotiated value, so protocol_version (a single string, by CSV
        # contract) cannot hold it. Carried here so the full list survives into
        # the JSON output instead of being computed in stage 3 and dropped.
        "modern_supported_versions": record.get("modern_supported_versions"),
        "evidence": record.get("evidence"),
        "sources": (seed_record or {}).get("sources", []),
        "verdict": rep["verdict"] if rep else None,
        "judged_host": rep.get("judged_host") if rep else None,
        # Whether (and how) stage 4 asked a registry about this target's
        # representative row - REGISTERED/UNREGISTERED/INCONCLUSIVE mean it
        # asked; NOT_APPLICABLE/NOT_ASKED mean it didn't and say why not. Kept
        # as its own field rather than folded into `verdict` since it is a
        # property of the LOOKUP, not of the takeover judgement.
        "rdap_status": rep.get("rdap_status") if rep else None,
        "takeover_verdicts": [
            {"host": vr.get("judged_host"), "verdict": vr["verdict"]}
            for vr in verdict_recs if is_claim(vr["verdict"])
        ],
        "llm": llm_rec["llm"] if llm_rec else None,
        "observed_at": observed_at,
        "days_since_last_seen": _days_since_last_seen(seed_observed_at, now),
    }
    all_verdicts = [{"host": vr.get("judged_host"), "verdict": vr["verdict"]}
                    for vr in verdict_recs]
    sibling_disagreement = any(
        vr.get("host") in (disagreeing_hosts or ()) for vr in verdict_recs)
    candidate["contradictions"] = _contradictions(candidate, all_verdicts, sibling_disagreement)
    return candidate


def _sort_key(candidate):
    verdict = candidate["verdict"]
    return (not (verdict and is_claim(verdict)), candidate["target"])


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
        # No verdict_takeoverable column: it was one word for two questions.
        # A consumer wanting the old meaning reads served == NOTHING and
        # claimable_grade == HIGH, which is `is_claim` in stage 4.
        "verdict_served": verdict.get("served", ""),
        "verdict_claimable_grade": (verdict.get("claimable") or {}).get("grade", ""),
        "verdict_claimable_via": (verdict.get("claimable") or {}).get("via") or "",
        "verdict_method": verdict.get("method", ""),
        "verdict_platform": verdict.get("platform", ""),
        "verdict_confidence": verdict.get("confidence", ""),
        "verdict_review": verdict.get("review", ""),
        "verdict_reason": verdict.get("reason", ""),
        "rdap_status": candidate.get("rdap_status") or "",
        "rdap_pending_release": (verdict.get("rdap_lifecycle") or {}).get(
            "pending_release", ""),
        "rdap_pending_release_reasons": ";".join(
            (verdict.get("rdap_lifecycle") or {}).get("pending_release_reasons", [])),
        "contradictions": ";".join(candidate.get("contradictions") or []),
        "llm_is_plausibly_mcp": llm.get("is_plausibly_mcp", ""),
        "llm_priority": llm.get("priority", ""),
        "llm_one_line_verdict": llm.get("one_line_verdict", ""),
        "protocol_version": candidate.get("protocol_version") or "",
        "protocol_version_source": candidate.get("protocol_version_source") or "",
        "observed_at": candidate["observed_at"] or "",
        "days_since_last_seen": candidate["days_since_last_seen"]
        if candidate["days_since_last_seen"] is not None else "",
    }


def _protocol_versions(candidates):
    """Run-level version census, split by what the number actually proves.

    The probe offers config.MCP_OFFER_VERSION (the newest revision that still
    has an initialize), and a server answers `SUPPORTED.includes(offered) ?
    offered : LATEST`. So a reply BELOW the offer is that server's own ceiling -
    a real fallback - while a reply AT the offer is only a floor ("supports the
    newest", nothing more). Averaging the two together is what made the old
    census read as an ecosystem stuck on 2025-03-26, so they are never summed.
    """
    fallback, at_offer = Counter(), Counter()
    for c in candidates:
        version = c.get("protocol_version")
        if not version:
            continue
        bucket = fallback if version < config.MCP_OFFER_VERSION else at_offer
        bucket[version] += 1
    return {
        "offered": config.MCP_OFFER_VERSION,
        "fallback_to_older": dict(sorted(fallback.items())),
        "at_or_above_offer": dict(sorted(at_offer.items())),
        "unknown": sum(1 for c in candidates if not c.get("protocol_version")),
    }


def _source_coverage(candidates):
    """T16: per-source groupby for the run header - how many targets each
    source contributed, how many it's the ONLY source for, and what fraction
    of its targets show positive MCP evidence. Sourced from each candidate's
    seed sources list, not re-derived from raw source files."""
    per_source = defaultdict(lambda: {"targets": 0, "unique": 0, "mcp_positive": 0})
    for c in candidates:
        names = sorted({s.get("source") for s in (c.get("sources") or []) if s.get("source")})
        if not names:
            continue
        positive = c.get("mcp_state") in MCP_POSITIVE_STATES
        for name in names:
            per_source[name]["targets"] += 1
            if positive:
                per_source[name]["mcp_positive"] += 1
        if len(names) == 1:
            per_source[names[0]]["unique"] += 1
    return {
        name: {
            "targets": v["targets"],
            "unique": v["unique"],
            "mcp_positive_rate": round(v["mcp_positive"] / v["targets"], 4) if v["targets"] else 0.0,
        }
        for name, v in sorted(per_source.items())
    }


def run(state_path=None, verdicts_path=None, llm_path=None, seed_path=None,
        captures_path=None, output_path=None, csv_path=None, contact=None,
        stage_timings=None, now_fn=None, seed_stats_path=None):
    state_path = state_path or config.STAGE_FILES["03"]
    verdicts_path = verdicts_path or config.STAGE_FILES["04"]
    llm_path = llm_path or config.STAGE_FILES["05"]
    seed_path = seed_path or config.STAGE_FILES["01"]
    captures_path = captures_path or config.STAGE_FILES["02"]
    output_path = output_path or config.STAGE_FILES["06"]
    csv_path = csv_path or os.path.splitext(output_path)[0] + ".csv"
    seed_stats_path = seed_stats_path or config.SEED_STATS_FILE

    state = _read_stage_or_empty(state_path)
    seed = _read_stage_or_empty(seed_path)
    verdicts = _read_stage_or_empty(verdicts_path)
    llm_records = _read_stage_or_empty(llm_path)
    seed_stats = read_stage(seed_stats_path) if os.path.exists(seed_stats_path) else {}

    verdicts_by_target = defaultdict(list)
    for r in verdicts:
        verdicts_by_target[r["target_id"]].append(r)
    llm_by_target = {r["target_id"]: r for r in llm_records}
    seed_by_target = {r["target_id"]: r for r in seed}
    observed_at_by_target = _latest_observed_at(captures_path)
    now = (now_fn or _default_now)()
    # Sibling disagreement is a property of a HOST across the whole run, not
    # of one target's own verdict rows - two target_ids (e.g. the same name on
    # two ports) each see only their own row, so the comparison has to happen
    # over every verdict before it is split up by target below.
    disagreeing_hosts = _sibling_disagreements(verdicts)

    candidates = [
        _build_candidate(
            record,
            verdicts_by_target.get(record["target_id"], []),
            llm_by_target.get(record["target_id"]),
            seed_by_target.get(record["target_id"]),
            observed_at_by_target.get(record["target_id"]),
            now,
            disagreeing_hosts,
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
            "mcp_offer_version": config.MCP_OFFER_VERSION,
        },
        # Each source's own observation window bounds every honest darkness
        # claim FOR TARGETS THAT SOURCE SEEDED: a target can never be
        # truthfully reported as dark for longer than ITS SOURCE's window is
        # wide (T13). Reported per source name (T25) - a mixed Shodan+Censys
        # seed has two different windows, not one spanning both.
        "seed_observation_window": _seed_observation_window_by_source(seed),
        "source_coverage": _source_coverage(candidates),
        # The version census, and the offer it was measured against - a
        # reply below the offer is a ceiling, one at it is only a floor.
        "protocol_versions": _protocol_versions(candidates),
        "funnel": {
            "seed_targets": len(seed),
            # T20: counted and excluded during stage 1, surfaced here so a
            # reader can see the population was cleaned rather than trusting
            # a log line that scrolled by during ingestion.
            "honeypots_dropped": seed_stats.get("dropped_honeypots", 0),
            "captures": len(read_jsonl(captures_path)),
            "targets_classified": len(state),
            "dark_candidates": len(verdicts),
            "llm_judged": len(llm_records),
            "claims": sum(1 for r in verdicts if is_claim(r["verdict"])),
        },
        # Zero on a healthy run. A non-zero count is a pipeline defect, not
        # a finding - see _contradictions.
        "contradictions": dict(sorted(Counter(
            name for c in candidates for name in c["contradictions"]).items())),
        "stage_timings": stage_timings or {},
    }

    write_stage(output_path, {"header": header, "candidates": candidates})

    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for candidate in candidates:
            writer.writerow(_csv_row(candidate))

    return {"header": header, "candidates": candidates}
