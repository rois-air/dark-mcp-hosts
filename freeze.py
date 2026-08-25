#!/usr/bin/env python3
"""Freeze a finished run into snapshots/<name>/ - the 2026-08-16 layout, by script.

    ./freeze.py <run-dir> <snapshot-name> "<why>"

Copies the stage files, joins the header/histograms into MANIFEST.json, writes
SHA256SUMS, and chmods the whole tree read-only. run.log is gzipped in (the
08-13 and 08-16 snapshots dropped it, which lost the only record of how long
stage 2 actually took).

ponytail: no --force, no partial-refreeze, no dry-run. A snapshot is written
once; if it is wrong, `chmod -R u+w` and delete it.
"""
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from darkhosts.stages.s4_takeover import is_claim  # noqa: E402

STAGES = ["01_seed.json", "01_seed_stats.json", "02_captures.jsonl",
          "03_state.json", "04_verdicts.json", "05_llm.json"]


def rows(path, *keys):
    """Stage files are a list, or a dict wrapping one - unwrap either."""
    d = json.load(open(path))
    if isinstance(d, list):
        return d
    for k in keys:
        if k in d:
            return d[k]
    return list(d.values())[0]


def main(run_dir, name, why):
    repo = os.path.dirname(os.path.abspath(__file__))
    # Overridable so the test can freeze into a tmpdir instead of the real
    # census; nothing else has any business pointing this elsewhere.
    root = os.environ.get("DARKHOSTS_SNAPSHOT_DIR") or os.path.join(repo, "snapshots")
    snap = os.path.join(root, name)
    if os.path.exists(snap):
        sys.exit(f"{snap} already exists - refusing to overwrite a frozen snapshot")
    os.makedirs(os.path.join(snap, "out"))

    present = [f for f in STAGES if os.path.exists(os.path.join(run_dir, f))]
    for f in present:
        shutil.copy2(os.path.join(run_dir, f), os.path.join(snap, f))
    for f in ("candidates.csv", "candidates.json"):
        src = os.path.join(run_dir, f)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(snap, "out", f))
    log = os.path.join(run_dir, "run.log")
    if os.path.exists(log):
        with open(log, "rb") as fh, gzip.open(os.path.join(snap, "run.log.gz"), "wb") as gz:
            shutil.copyfileobj(fh, gz)

    state = rows(os.path.join(snap, "03_state.json"), "targets", "records")
    seed = rows(os.path.join(snap, "01_seed.json"), "targets")
    hdr = json.load(open(os.path.join(snap, "out", "candidates.json")))["header"]
    # Every optional stage file is guarded: 08-10 ran no stage 1, 08-10/08-13 ran
    # no stage 5, and a run cut short has no verdicts. Only 01/02/03 and the
    # stage-6 join are assumed, because without those there is no census to freeze.
    verdicts_path = os.path.join(snap, "04_verdicts.json")
    verdicts = rows(verdicts_path, "verdicts") if os.path.exists(verdicts_path) else []
    tk = [v for v in verdicts
          if isinstance(v.get("verdict"), dict) and is_claim(v["verdict"])]

    llm_note = "stage 5 not run"
    llm_path = os.path.join(snap, "05_llm.json")
    if os.path.exists(llm_path):
        llm = rows(llm_path)
        bad = sum(1 for r in llm if (r.get("llm") or {}).get("is_plausibly_mcp") is None)
        llm_note = (f"RAN, {bad}/{len(llm)} rows have is_plausibly_mcp=null"
                    + (" - treat as if stage 5 did not run" if bad == len(llm) else ""))

    src_counts = Counter(s["source"] for t in seed for s in t["sources"])
    man = {
        "snapshot": name,
        "taken_at": subprocess.run(["date", "-I"], capture_output=True, text=True).stdout.strip(),
        "why": why,
        "code_commit": subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                                      capture_output=True, text=True).stdout.strip(),
        "code_commit_subject": subprocess.run(["git", "-C", repo, "log", "-1", "--format=%s"],
                                              capture_output=True, text=True).stdout.strip(),
        "stage_files": present,
        "stage_5_llm": llm_note,
        "seed": {
            "targets": len(seed),
            "distinct_names": len({t["authority"] for t in seed}),
            "ports": dict(Counter(t["port"] for t in seed).most_common()),
            # `sources` stays a LIST of names, matching 08-13 and 08-16, because
            # that is the key readers derive the arm from - emitting the counts
            # here instead would have been a fourth incompatible shape (08-10
            # already uses a bare string under `source`). Counts go beside it.
            "sources": sorted(src_counts),
            "source_counts": dict(src_counts.most_common()),
        },
        "run_header": hdr,
        "mcp_state_histogram": dict(Counter(t.get("mcp_state") for t in state).most_common()),
        "liveness_histogram": dict(Counter(t.get("liveness") for t in state).most_common()),
        "funnel": hdr.get("funnel"),
        "takeover": {
            "verdict_rows": len(verdicts),
            "takeoverable_rows": len(tk),
            "takeoverable_names": sorted({v["host"] for v in tk}),
            "detail": [dict(target_id=v["target_id"], **v["verdict"]) for v in tk],
        },
        "boundary": "Detection only. Nothing was registered, claimed, purchased, or "
                    "provisioned. Active footprint was the MCP fingerprint probe + at most "
                    "one GET per dark candidate + passive RDAP, throttled globally and to "
                    "one concurrent request per host.",
    }
    with open(os.path.join(snap, "MANIFEST.json"), "w") as f:
        json.dump(man, f, indent=1)
        f.write("\n")

    files = ["MANIFEST.json"] + present + (["run.log.gz"] if os.path.exists(log) else []) \
        + [f"out/{f}" for f in ("candidates.csv", "candidates.json")
           if os.path.exists(os.path.join(snap, "out", f))]
    with open(os.path.join(snap, "SHA256SUMS"), "w") as f:
        for rel in files:
            h = hashlib.sha256()
            with open(os.path.join(snap, rel), "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            f.write(f"{h.hexdigest()}  {rel}\n")

    subprocess.run(["chmod", "-R", "a-w", snap], check=True)
    print(f"froze {len(files)} files -> {snap}")
    print(subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=snap,
                         capture_output=True, text=True).stdout, end="")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
