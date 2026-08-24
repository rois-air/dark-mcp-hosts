"""Capture-grain evidence rules shared by stage 4 and the review console.

Pure, network-free by construction: this module exists so a caller that only
needs "which capture would stage 4 have picked" (the review console) never
has to import stage 4's own asyncio/dns/httpx machinery to get it. Stage 4
(`darkhosts.stages.s4_takeover`) re-exports both names rather than
redefining them, so the two call sites cannot drift apart.

Neither rule runs inside stage 4's own verdict lane (that lane never reads
02_captures.jsonl - it judges DNS and, at most, one fresh GET). They are
stage 4's OWN pure rules nonetheless: `_confirm_body` always GETs a host's
root path, so a rule that ranks a recorded capture by how closely it
resembles that request - usable first, then GET, then root path - is what
makes any OTHER reader's pick of "the discriminating capture" faithful to
what stage 4 would itself have seen.
"""

# A capture whose status is one of these is a transport-level artifact (a
# method refusal, a dead gateway) and says nothing about what is actually on
# the host - it must never win a selection meant to represent real evidence.
_UNUSABLE_STATUSES = frozenset((405, 501, 502, 503, 504))


def _capture_rank(capture):
    """usable status, then GET, then root path - highest-priority first.

    `method` falls back to `http_method` then `probe_mode`: stage 4's own
    02_captures.jsonl carries `method` (POST/GET/MODERN), but
    analysis.pipeline_reader splits that key before a reader outside stage 4
    ever sees it (R02/R23 - the field mixes real HTTP verbs with the probe
    ladder's own sentinel, and reporting a verb as `method` or `probe_mode`
    would misname it), landing a verb under `http_method` and the ladder
    sentinel under `probe_mode` instead. Only one of the three is ever
    present on a given capture, so the identical value arrives under
    whichever name the reader that touched it first used."""
    method = capture.get("method") or capture.get("http_method") or capture.get("probe_mode")
    return (
        capture.get("http_status") not in _UNUSABLE_STATUSES,
        method == "GET",
        capture.get("path") == "/",
    )


def select_capture(captures):
    """The capture a reviewer should look at first, out of every capture
    already filtered to ONE host - ranked (usable, GET, root path), ties
    broken by file order (Python's sort is stable). Returns
    (selected, rank, runner_up): runner_up is the next-best distinct
    capture by this ranking, or None when there is at most one capture.
    (None, None, None) when `captures` is empty."""
    if not captures:
        return None, None, None
    ranked = sorted(captures, key=lambda c: tuple(-int(v) for v in _capture_rank(c)))
    selected = ranked[0]
    runner_up = ranked[1] if len(ranked) > 1 else None
    return selected, _capture_rank(selected), runner_up


def mcp_seen(captures):
    """Whether ANY capture already filtered to ONE host ever showed MCP
    evidence: MCP-Scanner's own high tier, or a raw '"jsonrpc"' key in the
    body - the tier alone misses a JSON-RPC envelope that best_tier, for
    whatever reason, never graded high."""
    return any(
        c.get("tier") == "high" or '"jsonrpc"' in (c.get("body_snippet") or "")
        for c in captures
    )
