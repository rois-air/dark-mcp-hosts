#!/usr/bin/env python3
"""Defensive holds: buy approved lapsed domains, claim approved tenant slots,
point both at a sinkhole - so a name the watcher found takeoverable cannot be
taken by someone else first. Design: ACQUIRE.md.

    ./acquire.py --approvals approvals.json

The domain lane (T37) is real: NamecheapClient below drives
namecheap.domains.getList/check/create over an INJECTED HTTP client, so
production runs really reconcile/quote/cap/buy and tests never touch the
network. The tenant-slot lane (Vercel/Railway, T40/T41) has no client yet, so
a platform row still only ever logs DRY_RUN or PLATFORM_ERROR.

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
import re
import xml.etree.ElementTree as ET

import httpx

from darkhosts.util_io import write_stage
from freeze import rows
from watch import watched_names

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

# One-year bounded hold (ACQUIRE.md "Renewal"): auto-renew stays off, so this
# is also the only duration ever requested from the registrar.
HOLD_YEARS = 1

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


def _registrant_contact():
    return {
        "FirstName": REGISTRANT_FIRST_NAME,
        "LastName": REGISTRANT_LAST_NAME,
        "Address1": REGISTRANT_ADDRESS,
        "City": REGISTRANT_CITY,
        "StateProvince": REGISTRANT_STATE,
        "PostalCode": REGISTRANT_POSTAL_CODE,
        "Country": REGISTRANT_COUNTRY,
        "Phone": REGISTRANT_PHONE,
        "EmailAddress": REGISTRANT_EMAIL,
    }


class NamecheapError(Exception):
    def __init__(self, command, messages):
        self.command = command
        self.messages = messages
        super().__init__(f"{command}: {'; '.join(messages) or 'unknown error'}")


# Substring heuristic, not a pinned error code: Namecheap's own docs for which
# numeric Error Number means "this TLD is not sold here" are not something we
# have a verified sample of, and guessing a code risks silently mis-sorting a
# transient failure as TLD_UNSUPPORTED. Every unsupported-TLD fixture this
# client is tested against says "TLD" alongside "invalid"/"not supported"/
# "unknown"/"not found" - so does every real vendor error message we could
# find describing this case. A registrar error that doesn't match falls
# through to REGISTRAR_ERROR instead, which is the safe direction to be wrong.
_UNSUPPORTED_TLD_RE = re.compile(
    r"\btld\b.*(?:invalid|not supported|unsupported|unknown|not found)", re.I)


def _is_unsupported_tld(exc):
    return any(_UNSUPPORTED_TLD_RE.search(m) for m in exc.messages)


class NamecheapClient:
    """Namecheap XML API, over an INJECTED http_client (an
    httpx.Client-shaped object exposing .get(url, params=...) -> a response
    with .text) so tests drive every method with recorded XML fixtures and
    never reach the network. Real usage passes an httpx.Client.
    """

    BASE_URL = "https://api.namecheap.com/xml.response"
    _NS = "{http://api.namecheap.com/xml.response}"

    def __init__(self, http_client, api_user, api_key, username, client_ip):
        self._http = http_client
        self._creds = {
            "ApiUser": api_user, "ApiKey": api_key,
            "UserName": username, "ClientIp": client_ip,
        }

    def _call(self, command, **params):
        resp = self._http.get(self.BASE_URL,
                              params={**self._creds, "Command": command, **params})
        root = ET.fromstring(resp.text)
        if root.get("Status") != "OK":
            errors_node = root.find(f"{self._NS}Errors")
            messages = [e.text for e in errors_node] if errors_node is not None else []
            raise NamecheapError(command, [m for m in messages if m])
        return root

    def get_list(self):
        """Every domain name this account currently holds - the source of
        truth ACQUIRE.md's reconcile step checks against."""
        root = self._call("namecheap.domains.getList")
        return {d.get("Name") for d in root.iter(f"{self._NS}Domain") if d.get("Name")}

    def quote(self, domain):
        """{"tld_supported", "available", "price"} for `domain`. `price` is
        None exactly when there is nothing to buy (unavailable, or the TLD
        isn't sold here)."""
        try:
            root = self._call("namecheap.domains.check", DomainList=domain)
        except NamecheapError as exc:
            if _is_unsupported_tld(exc):
                return {"tld_supported": False, "available": False, "price": None}
            raise
        result = root.find(f".//{self._NS}DomainCheckResult")
        available = (result.get("Available") or "false").lower() == "true"
        if not available:
            return {"tld_supported": True, "available": False, "price": None}
        premium = float(result.get("PremiumRegistrationPrice") or 0) or None
        price = premium if premium is not None else self._standard_price(domain)
        return {"tld_supported": True, "available": True, "price": price}

    def _standard_price(self, domain):
        """domains.check does not carry a price for a non-premium name -
        that lives in the reseller pricing API, keyed on the TLD alone."""
        tld = domain.partition(".")[2]
        root = self._call("namecheap.users.getPricing", ProductType="DOMAIN",
                          ProductCategory="REGISTER", ProductName=tld)
        price_node = root.find(f".//{self._NS}Price[@Duration='1']")
        return float(price_node.get("Price")) if price_node is not None else None

    def create(self, domain, years, contact):
        """WHOIS privacy on; auto-renew is simply never turned on, which is
        Namecheap's own default for a freshly created domain."""
        params = {"DomainName": domain, "Years": years,
                  "AddFreeWhoisguard": "yes", "WGEnabled": "yes"}
        for role in ("Registrant", "Tech", "Admin", "AuxBilling"):
            for field, value in contact.items():
                params[f"{role}{field}"] = value
        root = self._call("namecheap.domains.create", **params)
        result = root.find(f".//{self._NS}DomainCreateResult")
        return {"charged_amount": float(result.get("ChargedAmount") or 0),
                "domain_id": result.get("DomainID"),
                "order_id": result.get("OrderID")}

    def set_hosts(self, domain, records):
        """namecheap.domains.dns.setHosts REPLACES the whole record set for
        `domain` - every record the caller wants kept has to be in THIS one
        call. `records` is a list of (host_label, address) pairs, host_label
        "@" meaning the apex."""
        sld, _, tld = domain.partition(".")
        params = {"SLD": sld, "TLD": tld}
        for i, (host, address) in enumerate(records, 1):
            params[f"HostName{i}"] = host
            params[f"RecordType{i}"] = "A"
            params[f"Address{i}"] = address
        self._call("namecheap.domains.dns.setHosts", **params)


def _default_registrar_client():
    return NamecheapClient(httpx.Client(), api_user=NAMECHEAP_API_USER,
                           api_key=NAMECHEAP_API_KEY, username=NAMECHEAP_USERNAME,
                           client_ip=NAMECHEAP_CLIENT_IP)


def _sinkhole_records(domain, observed_names):
    """Apex plus every observed name under `domain`, as (host_label, ip)
    pairs for set_hosts - which REPLACES the whole record set, so every
    record has to come out of this one call. `observed_names` is any
    iterable of hostnames (e.g. watch.watched_names()'s keys); a name outside
    `domain`'s suffix is ignored."""
    suffix = "." + domain
    labels = {"@"}
    for name in observed_names:
        name = name.lower()
        if name.endswith(suffix):
            labels.add(name[:-len(suffix)])
    return [(label, ACQUIRE_SINKHOLE_IP) for label in sorted(labels)]


def _sort_key(row):
    # ponytail: alphabetical by domain/slot only, not impact-ordered by
    # strongest observed mcp_state or a human rank - upgrade when the
    # approvals queue is long enough that order pays for itself.
    return row.get("domain") or f"{row.get('platform')}:{row.get('slot')}"


def _process_domain_row(row, dry_run, registrar, held, spent, now, observed_names):
    """held is None when the getList reconcile itself failed - too unsafe to
    quote or buy against an unknown held-set, so every row errors rather than
    risking a double purchase. spent is a one-element list used as a mutable
    running total across the whole approved list, in `_sort_key` order.
    observed_names is watch.watched_names()'s host set, computed once for the
    whole run - used only after a real purchase, to point the apex and every
    name the census ever saw under it at the sinkhole.
    """
    domain = row["domain"]
    result = dict(row)
    if held is None:
        result["status"] = "REGISTRAR_ERROR"
        return result
    if domain in held:
        result["status"] = "ALREADY_HELD"
        return result
    try:
        quote = registrar.quote(domain)
    except Exception:
        result["status"] = "REGISTRAR_ERROR"
        return result
    if not quote.get("tld_supported", True):
        result["status"] = "TLD_UNSUPPORTED"
        return result
    price = quote.get("price")
    result["price"] = price
    if not quote.get("available") or price is None:
        result["status"] = "UNAVAILABLE"
        return result
    if price > ACQUIRE_MAX_PRICE_PER_DOMAIN:
        result["status"] = "EXCEEDED_DOMAIN_CAP"
        return result
    # A cap is a filter, not a stop: a row that doesn't fit the remaining
    # budget is skipped and every row after it is still evaluated.
    if spent[0] + price > ACQUIRE_MAX_SPEND_PER_RUN:
        result["status"] = "EXCEEDED_RUN_CAP"
        return result
    if dry_run:
        result["status"] = "DRY_RUN"
        return result
    try:
        registrar.create(domain, HOLD_YEARS, _registrant_contact())
    except Exception:
        result["status"] = "REGISTRAR_ERROR"
        return result
    spent[0] += price
    result["status"] = "PURCHASED"
    # ponytail: naive year-add (breaks on a Feb-29 `now`, once every 4 years);
    # switch to dateutil.relativedelta if that ever actually fires.
    result["expires_at"] = now.replace(year=now.year + HOLD_YEARS).isoformat()
    result["whois_privacy"] = "ON"
    result["auto_renew"] = "OFF"
    records = _sinkhole_records(domain, observed_names)
    try:
        registrar.set_hosts(domain, records)
        result["dns_records"] = records
    except Exception:
        result["dns_write_failed"] = True
    return result


def _process_platform_row(row, dry_run):
    """No platform client exists yet (T40/T41) - this is the seam that work
    hangs its real claim logic on."""
    result = dict(row)
    result["status"] = "DRY_RUN" if dry_run else "PLATFORM_ERROR"
    return result


def main(approvals_path, dry_run=True, registrar_client=None, now=None):
    repo = os.path.dirname(os.path.abspath(__file__))
    # Overridable so a test can run against a fixture approvals file and a
    # tmpdir log, same knob shape as DARKHOSTS_WATCH_DIR.
    acquire_dir = os.environ.get("DARKHOSTS_ACQUIRE_DIR") or os.path.join(repo, "acquire")
    snapshot_root = os.environ.get("DARKHOSTS_SNAPSHOT_DIR") or os.path.join(repo, "snapshots")
    now = now or datetime.date.today()
    approved = sorted(rows(approvals_path, "approvals"), key=_sort_key)

    domain_rows = [r for r in approved if "domain" in r]
    if domain_rows and registrar_client is None:
        registrar_client = _default_registrar_client()
    held = None
    if domain_rows:
        try:
            held = registrar_client.get_list()
        except Exception:
            held = None  # _process_domain_row treats None as "unsafe, error every row"

    # Only a real purchase writes DNS, so a dry run has no business reading
    # the whole census - watched_names() walks every snapshot on disk.
    observed_names = watched_names(snapshot_root) if (domain_rows and not dry_run) else {}

    spent = [0.0]
    processed = []
    for row in approved:
        if "domain" in row:
            processed.append(_process_domain_row(row, dry_run, registrar_client, held,
                                                  spent, now, observed_names))
        else:
            processed.append(_process_platform_row(row, dry_run))

    today = now.isoformat()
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
                         "--dry-run: every row still gets a real Namecheap "
                         "quote and the cap arithmetic runs for real, but no "
                         "domain is created and no platform slot is claimed.")
    a = ap.parse_args()
    main(a.approvals, dry_run=not a.live)
