"""Generator for T23's committed CT fixtures - offline, run by hand (mirrors
T16/T20/T22's own generate_*.py precedent). No live crt.sh access exists in
this environment, so these are synthetic crt.sh-JSON-shaped results (a list
of {"name_value": ...} cert rows) built at the exact scale prd.json's T23
story records as measured ground truth:

  - 266 distinct svc.mcp-<uuid>.fly.dev names (out of a 60,000-cert sample of
    >=200,000 - see adapters.FLYDEV_CLUSTER_SAMPLE_NOTE), plus a few decoy
    fly.dev names that must NOT match the cluster pattern.
  - 44 distinct *mcp*.pages.dev names, plus a decoy pages.dev name with no
    "mcp" in it that must NOT match.

Deterministic (a plain counter, not a random uuid) so the committed JSON is
reproducible byte-for-byte from this script.
"""
import json
import os

HERE = os.path.dirname(__file__)


def flydev_cluster_rows():
    rows = [
        {"name_value": f"svc.mcp-{i:08x}-a1b2-c3d4.fly.dev"}
        for i in range(266)
    ]
    # decoys: real fly.dev certs that must NOT be swept into the cluster.
    rows.append({"name_value": "unrelated-app.fly.dev"})
    rows.append({"name_value": "svc.other-00000001-a1b2-c3d4.fly.dev"})
    return rows


def pages_dev_rows():
    rows = [
        {"name_value": f"mcp-demo-{i:03d}.pages.dev"}
        for i in range(44)
    ]
    # decoy: a real pages.dev cert with no "mcp" in the name - must NOT match.
    rows.append({"name_value": "unrelated-project.pages.dev"})
    return rows


def main():
    with open(os.path.join(HERE, "flydev_cluster.json"), "w") as f:
        json.dump(flydev_cluster_rows(), f, indent=2)
        f.write("\n")
    with open(os.path.join(HERE, "pages_dev.json"), "w") as f:
        json.dump(pages_dev_rows(), f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
