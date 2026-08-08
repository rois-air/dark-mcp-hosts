"""Generator for attribution_reference.json - offline, run by hand against the
real (gitignored) data/02_captures.jsonl, same pattern as
tests/fixtures/t12_reference/final_counts.py. Re-run and re-commit whenever
BASELINE_LINES in tests/test_s2b_attribution.py is bumped for a new baseline.
"""
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from darkhosts.stages import s2b_attribution as s2b  # noqa: E402
from darkhosts.util_io import read_jsonl  # noqa: E402

CAPTURES = REPO / "data" / "02_captures.jsonl"


def main():
    captures = read_jsonl(str(CAPTURES))
    with open(CAPTURES) as f:
        line_count = sum(1 for _ in f)

    grouped = s2b.group_by_target(captures)
    hints = s2b.harvest_hints(grouped)
    stats = s2b.harvest_stats(hints)
    attribution_queue = s2b.build_attribution_queue(grouped)
    wellknown_queue = s2b.build_wellknown_queue(grouped)

    out = {
        "baseline_lines": line_count,
        "target_count": len(grouped),
        "harvest_stats": stats,
        "attribution_queue_size": len(attribution_queue),
        "attribution_queue": attribution_queue,
        "wellknown_queue_size": len(wellknown_queue),
        "wellknown_queue": wellknown_queue,
    }
    dest = pathlib.Path(__file__).parent / "attribution_reference.json"
    dest.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    print(f"wrote {dest} from {line_count}-line baseline, {len(grouped)} targets")
    print(json.dumps(stats, indent=2))
    print("attribution_queue_size:", len(attribution_queue))
    print("wellknown_queue_size:", len(wellknown_queue))


if __name__ == "__main__":
    main()
