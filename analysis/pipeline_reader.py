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

02_captures.jsonl is 128-229MB in the loaded arms. A single ad hoc lookup
(the review panel, one target at a time) still pays for that with one linear
scan and no full-file index, because a page that only ever asks about one
target has no use for the other 999,999 rows' worth of parsed structure.

R19/RV27: a page that asks about EVERY target in a run - first R19's review
queue (`read_candidate`), now RV27's claimable-endpoints page, which walks
every verdict row and re-opens 01/02/03 for each one - cannot afford that
per-call linear scan repeated once per row: re-scanning a 130-229MB file once
per one of several thousand rows is exactly the O(rows x filesize) blow-up
that made `/claimable` never return (RV27). So every `read_*` function below
is backed by a per-run-directory INDEX (target_id -> its own rows), built by
one linear pass the first time any target in that file is asked for and
reused for every other target afterwards - in memory, in-process, never
written beside the data. The cache key is the file's own **identity**
- `(st_dev, st_ino, mtime_ns, size)`, not its path - so a re-run of the
pipeline that rewrites the file is picked up on the next call rather than
served stale (mtime_ns/size still change), and so are two DIFFERENT paths
that happen to name the SAME identity. That second case is not a hypothetical:
a re-judgement run directory that only re-checks DNS/RDAP without re-probing
MCP writes its own fresh `04_verdicts.json` but leaves `02_captures.jsonl`
untouched, and on the real `runs/` directory that "untouched" file is a
literal hardlink shared by up to six run directories (measured: two distinct
`02_captures.jsonl` bodies, 218MB and 123MB, are each the same inode under six
different run-directory paths). Keying the cache by path would parse that
same 341MB six times over; keying it by identity parses it once no matter
how many run directories point at it. A run directory touched only for one
target still pays for the whole file's parse cost up front (worse than the
old grep-first scan for that one call), which is the trade RV27 accepts:
bounded per UNIQUE FILE, not per row and not even per run directory, is what
makes a bulk page over `runs/`'s real hardlink layout bounded at all.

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

from darkhosts.stages.s4_takeover import is_claim


def is_claim_any_shape(verdict):
    """"Would we publish this?" over a verdict row of EITHER shape.

    Stage 4 split `takeoverable` into `served` + `claimable.grade` and stopped
    emitting the boolean. Post-split rows must go through `is_claim`, stage 4's
    own name for the policy, so this layer cannot drift from the judge.

    Pre-split rows still exist and are not rewritable: `runs/` holds 12,967 of
    them and every fixture under tests/fixtures/ is that shape. `is_claim`
    reads falsy on all of them, so a straight swap would silently reclassify
    every historical finding as "not a claim" - the same silent-empty failure
    this function exists to fix, pointed at the archive instead of the run.
    So the old field is still read, for reading history only. Nothing writes it.

    Named as a predicate on purpose. tests/test_detection_only.py flags any
    acquiring verb followed by an open paren anywhere outside acquire.py, and
    it reads raw text - docstrings included. That is right: a guard that asks
    "does this tree take things" should not have to tell a verb from a past
    participle, and a name this module never earns is not worth arguing for.

    ponytail: delete the second branch when no pre-split run or fixture is
    left to read - not before.
    """
    if not isinstance(verdict, dict):
        return False
    if "served" in verdict or "claimable" in verdict:
        return is_claim(verdict)
    return bool(verdict.get("takeoverable"))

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


def _identity(path):
    """(dev, ino, mtime_ns, size) - a file's real identity, not its path.
    Two paths sharing one identity are the same bytes (a hardlink), and every
    cache below is keyed on this so they are parsed exactly once between
    them; a path whose identity changes (rewritten in place, or replaced) is
    treated as a new file rather than served stale."""
    stat = os.stat(path)
    return (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)


_JSON_ARRAY_CACHE = {}  # identity -> {target_id: [rows, file order]}


def _json_array_index(path):
    """RV27: a JSON-array stage file (01/03/04/05), parsed once per file
    IDENTITY into a target_id-keyed index, exactly R19's `_candidates_index`
    pattern - a bulk page that asks about every target in the file pays for
    one parse of it, not one parse per target asked about, and not one parse
    per run-directory path that happens to hardlink the same file."""
    identity = _identity(path)
    cached = _JSON_ARRAY_CACHE.get(identity)
    if cached is not None:
        return cached
    with open(path) as f:
        rows = json.load(f)
    index = {}
    for row in rows:
        index.setdefault(row.get("target_id"), []).append(row)
    _JSON_ARRAY_CACHE[identity] = index
    return index


def _load_row_list(run_dir, filename, target_id):
    """UNKNOWN if `filename` doesn't exist; else the first row whose
    target_id matches, or None if the file exists but has no such row - a
    real "this stage never produced anything for this target", not a
    "we couldn't check"."""
    path = os.path.join(run_dir, filename)
    if not os.path.exists(path):
        return UNKNOWN
    matches = _json_array_index(path).get(target_id)
    return matches[0] if matches else None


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
    return list(_json_array_index(path).get(target_id, []))


def read_llm(run_dir, target_id):
    return _load_row_list(run_dir, LLM_FILE, target_id)


_CAPTURES_CACHE = {}  # identity -> {target_id: [rows, file order]}
_CAPTURES_WINDOW_CACHE = {}  # identity -> (min_observed_at, max_observed_at) | (None, None)


def _captures_index(path):
    """RV27: 02_captures.jsonl parsed by one linear pass per file IDENTITY
    into a target_id-keyed index, `method` already split into
    `http_method`/`probe_mode` - the same one-parse-per-identity trade
    `_json_array_index` makes for the JSON-array stages, applied to the
    JSONL one. A single-target caller (the review panel) still pays for the
    whole file's parse on its first touch of a given identity; a bulk caller
    (claimable.py, walking every verdict row) pays it exactly once instead
    of once per row and once per hardlinked run-directory path - see the
    module docstring. `capture_window`'s (min, max) `observed_at` is computed
    as a side effect of this same pass, never a second scan of the same
    bytes."""
    identity = _identity(path)
    cached = _CAPTURES_CACHE.get(identity)
    if cached is not None:
        return cached
    index = {}
    observed = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            ts = row.get("observed_at")
            if ts:
                observed.append(ts)
            if "method" in row:
                # `row` is freshly allocated by json.loads above and owned
                # solely by this iteration - safe to mutate in place, no copy.
                value = row.pop("method")
                if value in _HTTP_VERBS:
                    row["http_method"] = value
                elif value == _LADDER_MODE_VALUE:
                    row["probe_mode"] = value
            index.setdefault(row.get("target_id"), []).append(row)
    _CAPTURES_CACHE[identity] = index
    _CAPTURES_WINDOW_CACHE[identity] = (min(observed), max(observed)) if observed else (None, None)
    return index


def read_captures(run_dir, target_id):
    """UNKNOWN if 02_captures.jsonl doesn't exist; else every matching row,
    in file order, `method` split into `http_method` (a real verb) or
    `probe_mode` (the ladder's own sentinel) - never both, and never a
    guess when the raw value is neither."""
    path = os.path.join(run_dir, CAPTURES_FILE)
    if not os.path.exists(path):
        return UNKNOWN
    return list(_captures_index(path).get(target_id, []))


def capture_window(run_dir):
    """RV27: (min_observed_at, max_observed_at) across every row of this
    run directory's 02_captures.jsonl - (None, None) if the file is absent
    or carries no `observed_at` at all. A caller that needs only this window
    (claimable.py's provenance line) must not pay for a second full scan of
    a file `_captures_index` may already have parsed (or will later): this
    reuses the SAME cached pass, keyed on the file's identity rather than
    its path, so the window for a captures file hardlinked into several
    re-judgement run directories is computed once no matter how many of
    those directories ask for it."""
    path = os.path.join(run_dir, CAPTURES_FILE)
    if not os.path.exists(path):
        return (None, None)
    identity = _identity(path)
    cached = _CAPTURES_WINDOW_CACHE.get(identity)
    if cached is not None:
        return cached
    _captures_index(path)
    return _CAPTURES_WINDOW_CACHE[identity]


def _candidates_path(run_dir):
    for rel in CANDIDATES_REL_PATHS:
        path = os.path.join(run_dir, rel)
        if os.path.exists(path):
            return path
    return None


_CANDIDATES_CACHE = {}  # identity -> {target: row}


def _candidates_index(path):
    """The whole file parsed once per file IDENTITY, into a target-keyed
    index - first row wins a duplicate target, matching the pre-cache
    linear-scan behaviour. Re-fetched whenever the file's own identity
    changes, so a re-run of the pipeline is picked up rather than served a
    stale index; two paths sharing one identity (a hardlink) share one
    parse."""
    identity = _identity(path)
    cached = _CANDIDATES_CACHE.get(identity)
    if cached is not None:
        return cached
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
    _CANDIDATES_CACHE[identity] = index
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
