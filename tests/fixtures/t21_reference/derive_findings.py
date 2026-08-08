"""T21 reference derivation - recomputes FINDINGS.md's numbers from current data.

100% offline, pure re-interpretation of two sources, NEITHER committed (same
provenance pattern as ../t22_reference/measure_cors_blind_spot.py):

  - the raw Shodan `shodan download` export used for this project's run,
    /data/dev/air/mcp-hits-tls.json.gz (2,298 lines) - read directly for
    cert SANs (via MCP-Scanner's own cert_names) and Shodan's own crawl
    metadata (_shodan.options.hostname, tags, timestamp).
  - data/02_captures.jsonl (append-only, never committed) - re-classified
    through the CURRENT darkhosts.stages.s3_classify (T12 two-axis taxonomy,
    T16 target_id keying) rather than trusted from whatever data/03_state.json
    happens to hold on disk right now, since that file can be (and on this
    checkout, is) stale relative to the append-only captures file - see
    README.md "Why not just read data/03_state.json".

Run: python tests/fixtures/t21_reference/derive_findings.py > funnel.json
"""
import gzip
import json
import re
import sys
import collections
import pathlib
from datetime import datetime

REPO = pathlib.Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(REPO))

from darkhosts.stages import s3_classify  # noqa: E402
from darkhosts import adapters  # noqa: E402

SEED_EXPORT = pathlib.Path("/data/dev/air/mcp-hits-tls.json.gz")
CAPTURES = REPO / "data" / "02_captures.jsonl"
VERDICTS = REPO / "data" / "04_verdicts.json"

# The seven consumer-PaaS suffixes T21/T16 name explicitly - checked against
# the raw Shodan hostnames/domains fields, NOT the fuller adapters.PAAS_SUFFIXES
# (which by now also covers first-party platform extensions like
# azurecontainerapps.io that Shodan's explicit-hostname crawl already reaches -
# a different, smaller gap than the tenant-URL blind spot this list measures).
_NAMED_PAAS_SUFFIXES = (
    ".vercel.app", ".herokuapp.com", ".fly.dev", ".railway.app",
    ".onrender.com", ".workers.dev", ".netlify.app",
)

_EC2_PTR_RE = re.compile(r"^(ec2-[\d-]+|ip-[\d-]+)\.")
_CLOUD_SUFFIXES = (
    "compute.amazonaws.com", "compute-1.amazonaws.com", "compute.internal",
    "elb.amazonaws.com", "cloudapp.azure.com", "cloudapp.net",
    "azurewebsites.net", "googleusercontent.com", "1e100.net", "appspot.com",
    "hwclouds-dns.com", "aliyuncs.com", "cloudfront.net", "akamaiedge.net",
    "akamaitechnologies.com", "amazonaws.com",
)


def _name_kind(name):
    n = name.lower().rstrip(".")
    if _EC2_PTR_RE.match(n):
        return "ec2_ip_ptr"
    if any(n.endswith(suf) for suf in _CLOUD_SUFFIXES):
        return "cloud_generated"
    return "real_domain"


def _seed_records():
    with gzip.open(SEED_EXPORT, "rt") as f:
        for line in f:
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def classify_seed_names():
    """Per (ip,port) seed record: best name kind across its hostnames + domains.

    Precedence real_domain > ec2_ip_ptr > cloud_generated: a record with ANY
    real vhost name is not "PTR only" even though Shodan also lists the AWS
    reverse-DNS name alongside it (the common case - see README for examples).
    """
    counts = collections.Counter()
    honeypot = 0
    hostname_option = 0
    total = 0
    named_paas_hits = 0
    for r in _seed_records():
        total += 1
        tags = r.get("tags") or []
        if any("honeypot" in str(t).lower() for t in tags):
            honeypot += 1
        sh = r.get("_shodan") or {}
        if isinstance(sh, dict) and (sh.get("options") or {}).get("hostname"):
            hostname_option += 1

        names = {str(n) for n in (r.get("hostnames") or [])}
        names |= {str(n) for n in (r.get("domains") or [])}
        names = {n for n in names if n and "." in n}

        if any(n.lower().endswith(_NAMED_PAAS_SUFFIXES) for n in names):
            named_paas_hits += 1

        if not names:
            counts["nameless"] += 1
            continue
        kinds = {_name_kind(n) for n in names}
        if "real_domain" in kinds:
            counts["real_domain"] += 1
        elif "ec2_ip_ptr" in kinds:
            counts["ec2_ip_ptr"] += 1
        else:
            counts["cloud_generated"] += 1
    return {
        "total_seed_records": total,
        "honeypot_tagged": honeypot,
        "hostname_option_records": hostname_option,
        "named_paas_suffix_hits": named_paas_hits,
        "cert_name_kind": dict(counts),
    }


def seed_observation_window():
    timestamps = [r.get("timestamp") for r in _seed_records() if r.get("timestamp")]
    return min(timestamps), max(timestamps)


def paas_membership_over_captures():
    hosts = set()
    with open(CAPTURES) as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            h = r.get("host")
            if h:
                hosts.add(h.lower())
    paas_hits = sorted(h for h in hosts if adapters.paas_suffix(h))
    return {"distinct_hosts_seen": len(hosts), "paas_suffix_hosts": paas_hits}


def dark_age_distribution(verdicts, window_end):
    """Days between each dark (ip,port)'s Shodan observation and the seed window's end."""
    ts_by_ipport = {(r.get("ip_str"), r.get("port")): r.get("timestamp") for r in _seed_records()}
    end = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
    ages = []
    for v in verdicts:
        ts = ts_by_ipport.get((v.get("ip"), v.get("port")))
        if not ts:
            continue
        ages.append((end - datetime.fromisoformat(ts.replace("Z", "+00:00"))).days)
    return {
        "matched": len(ages),
        "min_days": min(ages) if ages else None,
        "max_days": max(ages) if ages else None,
        "within_1_day_of_window_end": sum(1 for a in ages if a <= 1),
        "within_2_days_of_window_end": sum(1 for a in ages if a <= 2),
    }


def _flag_known_test_contamination(verdicts):
    """203.0.113.20/*.example is the documented dry-run-into-real-data artifact
    (TEST-NET-3 + reserved .example TLD - see FINDINGS.md "Data hygiene")."""
    flagged, clean = [], []
    for v in verdicts:
        if v.get("ip") == "203.0.113.20" or str(v.get("host", "")).endswith(".example"):
            flagged.append(v)
        else:
            clean.append(v)
    return flagged, clean


def main():
    seed_stats = classify_seed_names()
    window_start, window_end = seed_observation_window()
    paas_stats = paas_membership_over_captures()

    import tempfile
    tmp = tempfile.NamedTemporaryFile(suffix=".json", delete=False)
    tmp.close()
    state = s3_classify.run(input_path=str(CAPTURES), output_path=tmp.name)

    mcp_state_hist = collections.Counter(r["mcp_state"] for r in state)
    liveness_hist = collections.Counter(r["liveness"] for r in state)
    resolution_status_hist = collections.Counter(r.get("resolution_status") for r in state)

    verdict_stats = {"total": 0, "takeoverable_clean": 0, "by_method": {}, "flagged_contamination": 0}
    dark_age = None
    if VERDICTS.exists():
        verdicts = json.load(open(VERDICTS))
        flagged, clean = _flag_known_test_contamination(verdicts)
        verdict_stats["total"] = len(verdicts)
        verdict_stats["flagged_contamination"] = len(flagged)
        by_method = collections.Counter()
        takeoverable = 0
        for v in clean:
            vd = v.get("verdict") or {}
            by_method[vd.get("method")] += 1
            if vd.get("takeoverable"):
                takeoverable += 1
        verdict_stats["takeoverable_clean"] = takeoverable
        verdict_stats["by_method"] = dict(by_method)
        # Deliberately no hostnames/IPs in the printed (and committed) output -
        # a specific real takeover candidate is disclosure material, not a test
        # fixture; it belongs in FINDINGS.md (git-tracked but a findings report,
        # not a reusable code-test asset) or out/candidates.json, never baked
        # into a committed fixture that outlives this one run.
        verdict_stats["clean_takeoverable_platforms"] = collections.Counter(
            (v.get("verdict") or {}).get("platform")
            for v in clean if (v.get("verdict") or {}).get("takeoverable")
        )
        verdict_stats["clean_takeoverable_platforms"] = dict(verdict_stats["clean_takeoverable_platforms"])
        dark_age = dark_age_distribution(clean, window_end)

    capture_lines = sum(1 for _ in open(CAPTURES))

    out = {
        "derived_at_capture_line_count": capture_lines,
        "seed_observation_window": {"start": window_start, "end": window_end},
        "seed": seed_stats,
        "paas": paas_stats,
        "num_targets_target_id_keyed": len(state),
        "mcp_state_histogram": dict(mcp_state_hist),
        "liveness_histogram": dict(liveness_hist),
        "resolution_status_histogram": dict(resolution_status_hist),
        "takeover_verdicts": verdict_stats,
        "dark_age_days_vs_window_end": dark_age,
    }
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
