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

R19: a run's candidates.json (10-17MB in the loaded arms) is looked up once
per target by the review queue, so it is cached in-process per run
directory rather than re-parsed on every `read_candidate` call. The cache
key folds in the file's own (mtime_ns, size), so a re-run of the pipeline
that rewrites the file is picked up on the next call rather than served
stale - no cache file is ever written beside the data.

Two "we don't know" sentinels, never collapsed into a real answer:
- A whole missing file (05_llm.json most commonly, since neither loaded arm
  carries one; also 02/03/04 lacking) reads UNKNOWN, never as if the stage
  ran and found nothing.
- A present candidates.json row with no `contradictions` key reads UNKNOWN
  for that key alone, never [] - R08 will teach the pipeline to compute
  cross-port disagreement; until it does, silence must not read as clean.

The one field split rather than passed through verbatim: capture rows'
`method` mixes two different things in the real data - s2_probe.py's own
`_MODERN_METHOD` sentinel ("MODERN", the probe ladder's mode) AND real HTTP
verbs ("GET"/"POST", the legacy ladder's own step names). It is NOT true
that this field is never an HTTP verb - counted over the first 3000 capture
lines of two loaded arms, most values ARE verbs (1181 POST + 559 GET against
1260 MODERN on the registry arm; 1990 POST + 1009 GET and not one MODERN on
the 2026-08-10 arm). So `method` is split into two honestly-named fields:
`http_method`, populated only when the raw value is a real verb, and
`probe_mode`, populated only when it is the ladder's own sentinel. A raw
value that is neither (e.g. "REDIRECT", a synthetic capture emitted for a
dangling redirect target that never sent a request at all) gets neither
field - it is not guessed into either name. Every other field, in every
stage, keeps the name the pipeline wrote it under - a reviewer re-deriving a
verdict needs to find `judged_host` or `resolution_status` under the name
they already know from reading the
stage's own source.

stdlib only: json, os.
"""
import json
import os

UNKNOWN = "UNKNOWN"

# The only probe-ladder-mode sentinel s2_probe.py actually emits. There is
# no "LEGACY" sentinel in the real data - the legacy ladder's steps are
# identified by their own real HTTP verb instead (see the module docstring).
_LADDER_MODE_VALUE = "MODERN"
_HTTP_VERBS = frozenset({"GET", "POST"})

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


def read_verdicts(run_dir, target_id):
    """UNKNOWN if 04_verdicts.json doesn't exist; else every row matching
    target_id, in file order. A target can carry more than one
    04_verdicts.json row - one per dark host it owns, or a single
    host=None row for a DEAD_A_RECORD target with no dark name to judge -
    and both R05's target panel and R28's read_target need every row, not
    whichever happened to be first (R28: read_target used to call a
    first-match-only read_verdict; that function is gone)."""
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
    in file order, `method` split into `http_method` (a real verb) or
    `probe_mode` (the ladder's own sentinel) - never both, and never a
    guess when the raw value is neither."""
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
                value = row.pop("method")
                if value in _HTTP_VERBS:
                    row["http_method"] = value
                elif value == _LADDER_MODE_VALUE:
                    row["probe_mode"] = value
            rows.append(row)
    return rows


def _candidates_path(run_dir):
    for rel in CANDIDATES_REL_PATHS:
        path = os.path.join(run_dir, rel)
        if os.path.exists(path):
            return path
    return None


_CANDIDATES_CACHE = {}  # path -> ((mtime_ns, size), {target: row})


def _candidates_index(path):
    """The whole file parsed once per (path, mtime_ns, size) identity, into
    a target-keyed index - first row wins a duplicate target, matching the
    pre-cache linear-scan behaviour. Re-fetched whenever the file's own
    identity changes, so a re-run of the pipeline is picked up rather than
    served a stale index."""
    stat = os.stat(path)
    identity = (stat.st_mtime_ns, stat.st_size)
    cached = _CANDIDATES_CACHE.get(path)
    if cached is not None and cached[0] == identity:
        return cached[1]
    with open(path) as f:
        doc = json.load(f)
    index = {}
    for candidate in doc.get("candidates", []):
        target = candidate.get("target")
        if target is None or target in index:
            continue
        row = dict(candidate)
        if "contradictions" not in row:
            row["contradictions"] = UNKNOWN
        index[target] = row
    _CANDIDATES_CACHE[path] = (identity, index)
    return index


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
    return _candidates_index(path).get(target_id)


def read_target(run_dir, target_id):
    """Every stage's output for one target, in pipeline order.

    R28: `verdicts` carries every 04_verdicts.json row for this target_id
    (read_verdicts, not read_verdict) - a target can own more than one dark
    host and therefore more than one verdict row, and this one-call entry
    point must not silently drop all but the first. A caller that wants one
    row (e.g. the panel, scoped to the host under review) selects it
    explicitly from the list."""
    return {
        "seed": read_seed(run_dir, target_id),
        "captures": read_captures(run_dir, target_id),
        "state": read_state(run_dir, target_id),
        "verdicts": read_verdicts(run_dir, target_id),
        "llm": read_llm(run_dir, target_id),
        "candidates": read_candidate(run_dir, target_id),
    }
