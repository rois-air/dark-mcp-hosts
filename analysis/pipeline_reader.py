"""R02: one target's whole pipeline history out of a run directory.

A run directory (a frozen `snapshots/<id>/`, or any directory shaped like
one) holds 01_seed.json, 02_captures.jsonl, 03_state.json, 04_verdicts.json,
an optional 05_llm.json, and out/candidates.json + out/candidates.csv. Today
that is four files a reviewer greps by hand to see one target's whole story;
this module is the one call that returns all of it, in pipeline order, with
the field names the pipeline actually wrote.

Read-only, always: every file here is opened for reading only, nothing is
created, truncated or moved, and no index/cache file is ever placed beside
the data - a frozen snapshot is chmod a-w and SHA256SUMS must keep verifying.

02_captures.jsonl is 128-229MB in the loaded arms, so it is scanned line by
line, and a line is only ever json.loads'd once a cheap substring check
shows the requested target_id could be on it - the file is never held whole
in memory, and JSON is never parsed for a line that cannot match.

Two "we don't know" sentinels, never collapsed into a real answer:
- A whole missing file (05_llm.json most commonly, since neither loaded arm
  carries one; also 02/03/04 lacking) reads UNKNOWN, never as if the stage
  ran and found nothing.
- A present candidates.json row with no `contradictions` key reads UNKNOWN
  for that key alone, never [] - R08 will teach the pipeline to compute
  cross-port disagreement; until it does, silence must not read as clean.

The one field renamed rather than passed through verbatim: capture rows'
`method` is the PROBE LADDER's mode (MODERN/LEGACY, s2_probe.py's
_MODERN_METHOD), not an HTTP verb, and reporting it as `method` would read
as one. Every other field, in every stage, keeps the name the pipeline wrote
it under - a reviewer re-deriving a verdict needs to find `judged_host` or
`resolution_status` under the name they already know from reading the
stage's own source.

stdlib only: json, os.
"""
import json
import os

UNKNOWN = "UNKNOWN"

SEED_FILE = "01_seed.json"
CAPTURES_FILE = "02_captures.jsonl"
STATE_FILE = "03_state.json"
VERDICTS_FILE = "04_verdicts.json"
LLM_FILE = "05_llm.json"
CANDIDATES_REL_PATHS = (
    os.path.join("out", "candidates.json"),
    "candidates.json",
)


def _load_row_list(run_dir, filename, target_id):
    """UNKNOWN if `filename` doesn't exist; else the first row whose
    target_id matches, or None if the file exists but has no such row - a
    real "this stage never produced anything for this target", not a
    "we couldn't check"."""
    path = os.path.join(run_dir, filename)
    if not os.path.exists(path):
        return UNKNOWN
    with open(path) as f:
        rows = json.load(f)
    for row in rows:
        if row.get("target_id") == target_id:
            return row
    return None


def read_seed(run_dir, target_id):
    return _load_row_list(run_dir, SEED_FILE, target_id)


def read_state(run_dir, target_id):
    return _load_row_list(run_dir, STATE_FILE, target_id)


def read_verdict(run_dir, target_id):
    return _load_row_list(run_dir, VERDICTS_FILE, target_id)


def read_verdicts(run_dir, target_id):
    """UNKNOWN if 04_verdicts.json doesn't exist; else every row matching
    target_id, in file order. Unlike read_verdict (first match only), a
    target can carry more than one 04_verdicts.json row - one per dark host
    it owns, or a single host=None row for a DEAD_A_RECORD target with no
    dark name to judge - and R05's target panel needs the row for one
    specific (target_id, host) pair, not whichever happened to be first."""
    path = os.path.join(run_dir, VERDICTS_FILE)
    if not os.path.exists(path):
        return UNKNOWN
    with open(path) as f:
        rows = json.load(f)
    return [row for row in rows if row.get("target_id") == target_id]


def read_llm(run_dir, target_id):
    return _load_row_list(run_dir, LLM_FILE, target_id)


def read_captures(run_dir, target_id):
    """UNKNOWN if 02_captures.jsonl doesn't exist; else every matching row,
    in file order, `method` renamed to `probe_mode`."""
    path = os.path.join(run_dir, CAPTURES_FILE)
    if not os.path.exists(path):
        return UNKNOWN
    rows = []
    with open(path) as f:
        for line in f:
            if target_id not in line:
                continue
            row = json.loads(line)
            if row.get("target_id") != target_id:
                continue
            if "method" in row:
                row = dict(row)
                row["probe_mode"] = row.pop("method")
            rows.append(row)
    return rows


def _candidates_path(run_dir):
    for rel in CANDIDATES_REL_PATHS:
        path = os.path.join(run_dir, rel)
        if os.path.exists(path):
            return path
    return None


def read_candidate(run_dir, target_id):
    """UNKNOWN if no candidates.json exists at all under the run directory
    (out/candidates.json or, failing that, candidates.json directly). If the
    file exists but carries no row for this target, None - the pipeline did
    check and this target simply isn't a candidate. A row that exists but
    lacks `contradictions` gets that one key backfilled to UNKNOWN rather
    than left to look like an empty, resolved list."""
    path = _candidates_path(run_dir)
    if path is None:
        return UNKNOWN
    with open(path) as f:
        doc = json.load(f)
    row = None
    for candidate in doc.get("candidates", []):
        if candidate.get("target") == target_id:
            row = candidate
            break
    if row is None:
        return None
    row = dict(row)
    if "contradictions" not in row:
        row["contradictions"] = UNKNOWN
    return row


def read_target(run_dir, target_id):
    """Every stage's output for one target, in pipeline order."""
    return {
        "seed": read_seed(run_dir, target_id),
        "captures": read_captures(run_dir, target_id),
        "state": read_state(run_dir, target_id),
        "verdict": read_verdict(run_dir, target_id),
        "llm": read_llm(run_dir, target_id),
        "candidates": read_candidate(run_dir, target_id),
    }
