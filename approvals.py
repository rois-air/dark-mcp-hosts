#!/usr/bin/env python3
"""Turn review decisions and standing filters into an approvals file.

    ./approvals.py --out approvals.json
    ./acquire.py --approvals approvals.json          # then this, unchanged

This sits between the review console and `acquire.py` and does exactly one
job: work out WHAT to acquire for each approved host. `acquire.py` is not
touched - it still reads a plain approvals file, so the money path keeps its
own closed status vocabulary and its own caps.

Two sources of approval, deliberately different:

HUMAN DECISIONS. A `review_decision` row with verdict='confirmed' that is
still live (`superseded_by IS NULL`). Each row names the `run_id` it was
taken against, and a run directory is immutable and checksummed, so we
re-open THAT run and read the verdict the reviewer actually had on screen.
Not the newest run: the newest one may not even contain the host, because
seeds change between runs, and an absence there is indistinguishable from
"no longer claimable".

STANDING FILTERS. The approvals configuration (analysis-db/approvals-config.json)
- a file of named predicates ("registry-sourced Railway names graded MEDIUM or
better"). These are re-evaluated against the LATEST run on every
invocation, so a filter keeps authorising new matches as the pipeline finds
them - that is what a standing rule means, and it is why every row one
produces is stamped `approved_by: "filter:<name>"` rather than passed off as
something a person looked at.

WHAT THIS DOES NOT DO: re-check whether a finding is still true. There is no
join back to the current verdict. That is deliberate - the registrar and the
platform answer the question authoritatively and for free at the last step
(`domains.check` -> UNAVAILABLE, getList -> ALREADY_HELD, a failed claim ->
CLAIM_FAILED), all at zero cost, where a re-read of our own verdict is only
inference. What is therefore NOT covered: a finding that was wrong when it
was confirmed. Nothing downstream catches that; the click is the gate.
"""

import argparse
import json
import os
import sqlite3

import acquire
from analysis import decisions
from darkhosts.stages.s4_takeover import _registrable_domain

# Both halves of "what is approved" live beside the store they belong to, so
# there is one place to look. Without a default, an unset --db produced a
# config-only file and an unset --config produced a decisions-only one, both
# silently - config nobody can find is config nobody sets.
DECISIONS_DB = decisions.DB_PATH                                # analysis-db/census.sqlite
APPROVALS_CONFIG = os.path.join(decisions.DB_DIR, "approvals-config.json")

VERDICTS_FILE = "04_verdicts.json"
SEED_FILE = "01_seed.json"

# s4_takeover ranks NO < UNKNOWN < LOW < MEDIUM < HIGH, with UNKNOWN ABOVE NO
# on purpose: for triage, "we could not tell" deserves a second look where "we
# checked and it is not claimable" does not. That ordering is wrong for
# spending - a threshold at or below LOW quietly sweeps in UNKNOWN, which is
# the absence of evidence rather than weak evidence.
GRADE_RANK = {"NO": 0, "UNKNOWN": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4}
# Not a floor any more. A rule aimed below this is accepted and warned about
# on every run - see _check_spec.
WARN_BELOW_GRADE = "MEDIUM"

# A hard floor no filter can opt out of. `served` says what the host answers
# with RIGHT NOW, and a grade says nothing about it: on the reference run 295
# of 461 MEDIUM Railway rows answer served=APP, i.e. somebody's application is
# live on that slot. Claiming those is not a defensive hold, it is a collision
# with a live tenant, and a standing rule would do it 295 times unattended.
# UNKNOWN is excluded for the same reason it is excluded from `is_claim` - we
# could not tell, and that is not permission.
FILTER_REQUIRES_SERVED = "NOTHING"


class ApprovalsError(Exception):
    pass


def _platform_key(display_name):
    """04_verdicts.json carries the platform's DISPLAY name ("Railway",
    "Cloudflare Workers"); acquire.py routes on the lowercase key ("railway").
    One is for reading, the other is a dict key, and nothing in either file
    converts between them."""
    return (display_name or "").strip().lower().replace(" ", "_")


def _slot_suffixes():
    """platform key -> the cname suffixes that platform serves tenants on,
    read off platforms.json rather than hardcoded, so a platform added there
    needs no change here."""
    out = {}
    for entry in acquire_platforms():
        key = _platform_key(entry["platform"])
        for pattern in entry.get("cname_patterns") or []:
            out.setdefault(key, []).append(pattern.lstrip("*").lstrip("."))
    return out


def acquire_platforms():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "darkhosts", "platforms.json")
    with open(path) as f:
        return json.load(f)


def _slot_for(host, platform_key, suffixes):
    """The tenant name in front of a platform's own suffix, or None if this
    host does not sit on one.

    Refuses a remainder that still contains a dot. `a.b.vercel.app` is not a
    slot named "a.b" - it is a name we do not understand, and the shape of a
    thing we are about to claim is not somewhere to be approximately right.
    """
    for suffix in suffixes.get(platform_key, []):
        if host.endswith("." + suffix):
            slot = host[: -len(suffix) - 1]
            return slot if slot and "." not in slot else None
    return None


CAPTURES_FILE = "02_captures.jsonl"


def _index_cnames(run_dir):
    """(target_id, host) -> its observed CNAME chain, from the run's own
    captures.

    Needed because a custom domain pointing AT a platform does not carry the
    slot name in its own hostname: agents.samedaydesk.com is judged claimable
    because it CNAMEs to 7ae2fuh4.up.railway.app, and `7ae2fuh4` - the thing
    we would actually claim - appears nowhere in 04_verdicts.json. On the real
    2026-08-30 run this is 223 of the 461 Railway rows, so it is the common
    case rather than an edge one.
    """
    path = os.path.join(run_dir, CAPTURES_FILE)
    out = {}
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            chain = ((row.get("dns") or {}).get("cname_chain")) or []
            if chain:
                # setdefault: several captures per host (ports, paths, tiers);
                # the first one that saw a chain is as good as any, and they
                # agree - taking the last would make this order-dependent.
                out.setdefault((row.get("target_id"), row.get("host")), chain)
    return out


def resolve(verdict_row, run_id, approved_by, cnames=None):
    """One 04_verdicts.json row -> one approvals row for acquire.py, or raise
    ApprovalsError saying why it cannot be one.

    `via` decides the lane, because it is what stage 4 actually judged. The
    row it produces carries `grade` and `via` through to the acquire log, so
    the purchase records what evidence it rested on.
    """
    host = verdict_row.get("host")
    verdict = verdict_row.get("verdict") or {}
    claimable = verdict.get("claimable") or {}
    via = claimable.get("via")
    grade = claimable.get("grade")
    platform_key = _platform_key(verdict.get("platform"))

    if not host:
        raise ApprovalsError("verdict row has no host")
    if via is None:
        raise ApprovalsError(
            "verdict has no claimable.via - a pre-split run, which cannot say "
            "which lane this belongs to")

    base = {"host": host, "grade": grade, "via": via, "run_id": run_id,
            "approved_by": approved_by}

    if via == "rdap":
        # The registrable domain is NOT in the snapshot: stage 4 computes it at
        # _registrable_domain(host) to ask RDAP a question and never writes it
        # to the row. So it is re-derived here, behind acquire's own bare-suffix
        # refusal - that heuristic is right about ccTLDs (stemahead.co.za) and
        # hands back `github.io` for app.github.io, which is the direction that
        # spends money on something nobody can own.
        domain = _registrable_domain(host)
        if acquire._is_bare_public_suffix(domain):
            raise ApprovalsError(
                f"{host} reduces to {domain!r}, a public suffix - the boundary "
                f"is wrong and the rest of the row cannot be trusted either")
        return dict(base, domain=domain)

    if via in ("tenant_slot", "custom_domain"):
        if not platform_key:
            raise ApprovalsError(f"via={via!r} but the verdict names no platform")
        suffixes = _slot_suffixes()
        # The host itself first, then what it points at. A name already on the
        # platform's suffix IS the slot; a custom domain only borrows one.
        slot = source = None
        for candidate in [host] + list(cnames or []):
            slot = _slot_for(candidate, platform_key, suffixes)
            if slot:
                source = candidate
                break
        if slot is None:
            raise ApprovalsError(
                f"neither {host} nor its CNAME chain {list(cnames or [])} sits "
                f"on a known {platform_key} suffix, so the slot name cannot be "
                f"read off either")
        row = dict(base, platform=platform_key, slot=slot)
        if source != host:
            # NOT acquire.py's `custom_domain`, which asks it to attach a domain
            # TO a platform and which Railway refuses outright
            # (MECHANISM_UNSUPPORTED). This is the opposite direction: the slot
            # is the thing being claimed, and this records the third-party name
            # currently pointing at it - the reason the claim matters, and the
            # traffic it captures. Naming it `custom_domain` would route 223 of
            # the 461 Railway rows straight into a refusal.
            row["pointed_at_by"] = host
        return row

    raise ApprovalsError(f"unknown via {via!r}")


def _index_run(run_dir):
    """(target_id, host) -> verdict row, for one run directory."""
    with open(os.path.join(run_dir, VERDICTS_FILE)) as f:
        return {(r.get("target_id"), r.get("host")): r for r in json.load(f)}


def _seed_sources(run_dir):
    """target_id -> the seed sources that introduced it. Kept separate from
    the verdict row's own `provenance`, which is a different question and is
    PUBLISHED_LISTING for almost everything."""
    path = os.path.join(run_dir, SEED_FILE)
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        seed = json.load(f)
    targets = seed["targets"] if isinstance(seed, dict) else seed
    return {t.get("target_id"): _source_names(t.get("sources")) for t in targets}


def _source_names(sources):
    """01_seed.json's `sources` is a list of dicts, and each `source` is
    namespaced: "registry:official", "registry:pulsemcp", "registry:mcpso".
    Return both the full name and its family ("registry"), so a filter can say
    "anything from a registry" without listing all eight, and still name one
    exactly when it wants to."""
    names = set()
    for entry in sources or []:
        name = entry.get("source") if isinstance(entry, dict) else entry
        if not name:
            continue
        names.add(name)
        names.add(name.split(":", 1)[0])
    return sorted(names)


def _resolve(given, default, what):
    """The explicit path if given - and it must exist - else the default if it
    happens to be there, else None."""
    if given:
        if not os.path.exists(given):
            raise ApprovalsError(f"{what} {given!r} does not exist")
        return given
    return default if os.path.exists(default) else None


def live_confirmed(db_path):
    """Every confirmed, not-superseded review decision. An absent table means
    nobody has decided anything yet - which is zero approvals, not an error."""
    if not os.path.exists(db_path):
        return []
    conn = sqlite3.connect(db_path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='review_decision'"
        ).fetchone()
        if not exists:
            return []
        cur = conn.execute(
            "SELECT target_id, host, run_id FROM review_decision "
            "WHERE verdict='confirmed' AND superseded_by IS NULL")
        return [{"target_id": t, "host": h, "run_id": r} for t, h, r in cur]
    finally:
        conn.close()


def matches(verdict_row, sources, spec):
    """Does one verdict row satisfy one filter spec?

    Every clause in the spec is optional; an empty spec matches everything,
    which is why `main` refuses to run a filter that names no clause at all.
    The `served` floor is not part of the spec and cannot be relaxed by one.
    """
    verdict = verdict_row.get("verdict") or {}
    claimable = verdict.get("claimable") or {}

    if verdict.get("served") != FILTER_REQUIRES_SERVED:
        return False

    want_sources = spec.get("sources")
    if want_sources and not set(want_sources) & set(sources):
        return False
    want_platform = spec.get("platform")
    if want_platform and _platform_key(verdict.get("platform")) != _platform_key(want_platform):
        return False
    want_via = spec.get("via")
    if want_via and claimable.get("via") != want_via:
        return False
    min_grade = spec.get("min_grade")
    if min_grade:
        grade = claimable.get("grade")
        if grade not in GRADE_RANK or GRADE_RANK[grade] < GRADE_RANK[min_grade]:
            return False
    return True


def _check_spec(name, spec):
    """Raise on a spec that is malformed, return a warning string for one that
    is merely dangerous, None for one that is neither."""
    if not any(spec.get(k) for k in ("sources", "platform", "via", "min_grade")):
        raise ApprovalsError(
            f"filter {name!r} names no clause, so it would approve every row "
            f"in the run - refusing to treat that as a standing rule")
    min_grade = spec.get("min_grade")
    if min_grade and min_grade not in GRADE_RANK:
        raise ApprovalsError(f"filter {name!r}: unknown grade {min_grade!r}")
    if min_grade and GRADE_RANK[min_grade] < GRADE_RANK[WARN_BELOW_GRADE]:
        # OPERATOR DECISION 2026-08-30: this was a refusal and is now a
        # warning, deliberately - the console offers a standing rule on every
        # platform, including the ones whose every grade is UNKNOWN, and a
        # config the console can write but this file rejects is worse than no
        # floor at all. What made it a refusal still holds and is why the line
        # is printed on EVERY run rather than once at authoring time: UNKNOWN
        # outranks NO in this scale, so the threshold approves rows we could
        # not judge, unattended, for as long as the rule stands.
        return (f"filter {name!r}: min_grade {min_grade!r} is below "
                f"{WARN_BELOW_GRADE} - UNKNOWN outranks NO in this scale, so "
                f"this rule approves rows we could not judge at all")


def main(runs_dir, out_path, db_path=None, config_path=None, latest_run=None):
    # A path someone named and that is not there is a mistake worth stopping
    # for; a default that is not there just means that half is unused.
    db_path = _resolve(db_path or os.environ.get("DARKHOSTS_DECISIONS_DB"),
                       DECISIONS_DB, "decisions db")
    config_path = _resolve(config_path or os.environ.get("DARKHOSTS_APPROVALS_CONFIG"),
                           APPROVALS_CONFIG, "approvals config")
    approvals, unresolved, warnings = [], [], []

    def take(row, run_id, approved_by):
        try:
            key = (row.get("target_id"), row.get("host"))
            approvals.append(resolve(row, run_id, approved_by,
                                     cnames=cname_index(run_id).get(key)))
        except ApprovalsError as exc:
            # One row we cannot describe is not a reason to drop the batch:
            # every other approval in it is still good, and this one is
            # reported by name rather than silently missing.
            unresolved.append({"host": row.get("host"), "run_id": run_id,
                               "approved_by": approved_by, "reason": str(exc)})

    runs = {}

    def run_index(run_id):
        if run_id not in runs:
            runs[run_id] = _index_run(os.path.join(runs_dir, run_id))
        return runs[run_id]

    cname_cache = {}

    def cname_index(run_id):
        if run_id not in cname_cache:
            cname_cache[run_id] = _index_cnames(os.path.join(runs_dir, run_id))
        return cname_cache[run_id]

    for decision in live_confirmed(db_path) if db_path else []:
        run_id = decision["run_id"]
        if not run_id:
            unresolved.append({"host": decision["host"], "run_id": None,
                               "approved_by": "human",
                               "reason": "decision names no run_id, so the "
                                         "verdict it was taken against cannot "
                                         "be recovered"})
            continue
        row = run_index(run_id).get((decision["target_id"], decision["host"]))
        if row is None:
            unresolved.append({"host": decision["host"], "run_id": run_id,
                               "approved_by": "human",
                               "reason": f"no verdict for this host in run {run_id}"})
            continue
        take(row, run_id, "human")

    if config_path:
        with open(config_path) as f:
            specs = json.load(f)
        latest = latest_run or _latest_run(runs_dir)
        sources_by_target = _seed_sources(os.path.join(runs_dir, latest))
        index = run_index(latest)
        for name, spec in sorted(specs.items()):
            warning = _check_spec(name, spec)
            if warning:
                warnings.append(warning)
            for (target_id, _host), row in sorted(index.items(),
                                                  key=lambda kv: kv[0][0] or ""):
                if matches(row, sources_by_target.get(target_id, []), spec):
                    take(row, latest, f"filter:{name}")

    seen, deduped = set(), []
    for row in approvals:
        # A human decision and a standing filter can name the same host. The
        # human's row wins because it is first, and the duplicate is dropped
        # rather than acquired twice.
        key = (row.get("domain"), row.get("platform"), row.get("slot"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(row)

    read_from = {"decisions_db": db_path, "approvals_config": config_path}
    out = {"approvals": deduped, "unresolved": unresolved,
           "warnings": warnings, "read_from": read_from}
    with open(out_path, "w") as f:
        json.dump(out, f, indent=2)
    print(f"wrote {out_path}: {len(deduped)} approvals, {len(unresolved)} unresolved")
    for what, path in sorted(read_from.items()):
        print(f"  {what}: {path or 'not found, contributed nothing'}")
    for warning in warnings:
        print(f"  WARNING {warning}")
    return out_path


def _latest_run(runs_dir):
    names = sorted(d for d in os.listdir(runs_dir)
                   if os.path.exists(os.path.join(runs_dir, d, VERDICTS_FILE)))
    if not names:
        raise ApprovalsError(f"no run directory under {runs_dir} carries {VERDICTS_FILE}")
    return names[-1]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs-dir", default=os.environ.get("DARKHOSTS_RUNS_DIR", "runs"))
    ap.add_argument("--out", default="approvals.json")
    ap.add_argument("--db", default=os.environ.get("DARKHOSTS_DECISIONS_DB"))
    ap.add_argument("--config", default=os.environ.get("DARKHOSTS_APPROVALS_CONFIG"),
                    help="approvals configuration: the standing filters")
    a = ap.parse_args()
    main(a.runs_dir, a.out, db_path=a.db, config_path=a.config)
