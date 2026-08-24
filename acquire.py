#!/usr/bin/env python3
"""Defensive holds: buy approved lapsed domains, claim approved tenant slots,
point both at a sinkhole - so a name the watcher found takeoverable cannot be
taken by someone else first. Design: ACQUIRE.md.

    ./acquire.py --approvals approvals.json

Skeleton only (T36): the approvals contract, deterministic row order, and the
per-run log, mirroring watch.py's own <date>.json / T<HHMMSS> convention
exactly. No registrar or platform client exists yet - that lands with the
Namecheap lane (T37) and the Vercel/Railway lanes (T40/T41) - so every row
either logs DRY_RUN (the default) or, on an explicit --live opt-in,
REGISTRAR_ERROR / PLATFORM_ERROR: there is nothing behind the flag yet to
reach a purchase or claim path with.

acquire.py is the ONE file in this tree CLAUDE.md permits to spend money or
create provider resources; darkhosts/ and every other root-level file stay
detection-only (tests/test_detection_only.py enforces both halves).

An approvals row carries the EXPLICIT thing to acquire - a domain to buy, or
a platform+slot to claim - never a host acquire.py resolves the registrable
domain for itself: s4_takeover._registrable_domain is a documented heuristic,
not a public-suffix lookup, and must not be load-bearing for a purchase.
"""
import argparse
import datetime
import os

from darkhosts.util_io import write_stage
from freeze import rows

# Closed vocabulary: a status outside this set is a bug, not a new label.
DOMAIN_STATUSES = {
    "PURCHASED", "DRY_RUN", "ALREADY_HELD", "UNAVAILABLE",
    "EXCEEDED_DOMAIN_CAP", "EXCEEDED_RUN_CAP", "TLD_UNSUPPORTED",
    "REGISTRAR_ERROR",
}
PLATFORM_STATUSES = {
    "CLAIMED", "CLAIM_FAILED", "ALREADY_HELD", "PLATFORM_ERROR",
    "MECHANISM_UNSUPPORTED", "DRY_RUN",
}
ALL_STATUSES = DOMAIN_STATUSES | PLATFORM_STATUSES

# acquire-local config (ACQUIRE.md "Inputs"). Values only, never a literal
# credential or address - tests/test_detection_only.py's
# test_no_real_contact_address_anywhere_in_the_tree stays green because these
# are env-var NAMES, read at call time, not baked-in secrets.
ACQUIRE_MAX_PRICE_PER_DOMAIN = float(os.environ.get("ACQUIRE_MAX_PRICE_PER_DOMAIN", "20"))
ACQUIRE_MAX_SPEND_PER_RUN = float(os.environ.get("ACQUIRE_MAX_SPEND_PER_RUN", "200"))
ACQUIRE_SINKHOLE_IP = os.environ.get("ACQUIRE_SINKHOLE_IP")
ACQUIRE_SINKHOLE_URL = os.environ.get("ACQUIRE_SINKHOLE_URL")
NAMECHEAP_API_USER = os.environ.get("NAMECHEAP_API_USER")
NAMECHEAP_API_KEY = os.environ.get("NAMECHEAP_API_KEY")
NAMECHEAP_USERNAME = os.environ.get("NAMECHEAP_USERNAME")
NAMECHEAP_CLIENT_IP = os.environ.get("NAMECHEAP_CLIENT_IP")
VERCEL_TOKEN = os.environ.get("VERCEL_TOKEN")
RAILWAY_TOKEN = os.environ.get("RAILWAY_TOKEN")
# ICANN-required registrant contact fields for domains.create - env only.
REGISTRANT_FIRST_NAME = os.environ.get("ACQUIRE_REGISTRANT_FIRST_NAME")
REGISTRANT_LAST_NAME = os.environ.get("ACQUIRE_REGISTRANT_LAST_NAME")
REGISTRANT_EMAIL = os.environ.get("ACQUIRE_REGISTRANT_EMAIL")
REGISTRANT_PHONE = os.environ.get("ACQUIRE_REGISTRANT_PHONE")
REGISTRANT_ADDRESS = os.environ.get("ACQUIRE_REGISTRANT_ADDRESS")
REGISTRANT_CITY = os.environ.get("ACQUIRE_REGISTRANT_CITY")
REGISTRANT_STATE = os.environ.get("ACQUIRE_REGISTRANT_STATE")
REGISTRANT_POSTAL_CODE = os.environ.get("ACQUIRE_REGISTRANT_POSTAL_CODE")
REGISTRANT_COUNTRY = os.environ.get("ACQUIRE_REGISTRANT_COUNTRY")


def _sort_key(row):
    # ponytail: alphabetical by domain/slot only, not impact-ordered by
    # strongest observed mcp_state or a human rank - upgrade when the
    # approvals queue is long enough that order pays for itself.
    return row.get("domain") or f"{row.get('platform')}:{row.get('slot')}"


def _process_row(row, dry_run):
    """No registrar/platform client exists yet (see module docstring) - this
    is the seam T37/T40 hang real reconcile/quote/claim logic on.
    """
    result = dict(row)
    if dry_run:
        result["status"] = "DRY_RUN"
    elif "domain" in row:
        result["status"] = "REGISTRAR_ERROR"
    else:
        result["status"] = "PLATFORM_ERROR"
    return result


def main(approvals_path, dry_run=True):
    repo = os.path.dirname(os.path.abspath(__file__))
    # Overridable so a test can run against a fixture approvals file and a
    # tmpdir log, same knob shape as DARKHOSTS_WATCH_DIR.
    acquire_dir = os.environ.get("DARKHOSTS_ACQUIRE_DIR") or os.path.join(repo, "acquire")
    approved = sorted(rows(approvals_path, "approvals"), key=_sort_key)
    processed = [_process_row(row, dry_run) for row in approved]
    today = datetime.date.today().isoformat()
    out_path = os.path.join(acquire_dir, f"{today}.json")
    if os.path.exists(out_path):
        # A second run on the same date must not overwrite the first, exactly
        # like watch.py's collision handling.
        stamp = datetime.datetime.now().strftime("T%H%M%S")
        out_path = os.path.join(acquire_dir, f"{today}{stamp}.json")
    current = {"date": today, "dry_run": dry_run, "rows": processed}
    write_stage(out_path, current)
    print(f"wrote {out_path}")
    return out_path


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--approvals", default=os.environ.get("DARKHOSTS_APPROVALS"),
                    required=not os.environ.get("DARKHOSTS_APPROVALS"),
                    help="path to the approvals JSON (see ACQUIRE.md)")
    ap.add_argument("--live", action="store_true",
                    help="opt into real spending/claiming. Default is "
                         "--dry-run; no registrar/platform client exists yet, "
                         "so this flag cannot reach a purchase or claim path "
                         "today (see module docstring).")
    a = ap.parse_args()
    main(a.approvals, dry_run=not a.live)
