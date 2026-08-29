#!/usr/bin/env python3
"""Defensive holds: buy approved lapsed domains, claim approved tenant slots,
point both at a sinkhole - so a name the watcher found takeoverable cannot be
taken by someone else first. Design: ACQUIRE.md.

    ./acquire.py --approvals approvals.json

The domain lane (T37) is real: NamecheapClient below drives
namecheap.domains.getList/check/create over an INJECTED HTTP client, so
production runs really reconcile/quote/cap/buy and tests never touch the
network. The Vercel tenant-slot lane (T40) is real too: VercelClient drives
the create/list-domains/attach-domain/deploy calls over its own injected HTTP
client. The Railway tenant-slot lane (T41) is real as well: RailwayClient
drives its GraphQL create/create-domain/deploy/delete calls the same way. A
Railway CUSTOM-domain row is a different question - claim_custom_domain is
false in platforms.json (Railway demands a TXT record before routing, so a
dangling CNAME cannot be captured) - and logs MECHANISM_UNSUPPORTED without
attempting anything. Any other platform row still only ever logs DRY_RUN or
PLATFORM_ERROR.

acquire.py is the ONE file in this tree CLAUDE.md permits to spend money or
create provider resources; darkhosts/ and every other root-level file stay
detection-only (tests/test_detection_only.py enforces both halves).

An approvals row carries the EXPLICIT thing to acquire - a domain to buy, or
a platform+slot to claim - never a host acquire.py resolves the registrable
domain for itself: s4_takeover._registrable_domain is a documented heuristic,
not a public-suffix lookup, and must not be load-bearing for a purchase.

Two OPTIONAL fields carry the pipeline's judgment onto the row, both taken
straight from verdict.claimable: `grade` (HIGH/MEDIUM/LOW/NO/UNKNOWN) and
`via` (rdap/custom_domain/tenant_slot). Neither gates anything. `grade` is
recorded so the log shows what evidence a purchase rested on - it is NOT a
spend gate, because the registrar's own availability answer is fact where the
grade is our inference, and a human confirming the finding is what authorises
the spend. `via` is checked against the row's shape (see VIA_LANES) so the
pipeline's judgment and this tool's routing cannot silently drift apart.
Every field on an approvals row is copied onto its output row verbatim.
"""
import argparse
import asyncio
import datetime
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

import httpx
import tldextract

from darkhosts.util_io import write_stage
from darkhosts.util_net import TokenBucket
from freeze import rows
from watch import watched_names

# Closed vocabulary: a status outside this set is a bug, not a new label.
DOMAIN_STATUSES = {
    "PURCHASED", "DRY_RUN", "ALREADY_HELD", "UNAVAILABLE",
    "EXCEEDED_DOMAIN_CAP", "EXCEEDED_RUN_CAP", "TLD_UNSUPPORTED",
    "REGISTRAR_ERROR", "NOT_A_REGISTRABLE_DOMAIN",
}
PLATFORM_STATUSES = {
    "CLAIMED", "CLAIMED_UNVERIFIED", "CLAIM_FAILED", "ALREADY_HELD",
    "PLATFORM_ERROR", "MECHANISM_UNSUPPORTED", "DRY_RUN",
}

# A slot we captured is NEVER released. There is deliberately no delete/destroy
# call anywhere in this module: deleting a held slot hands it straight back to
# whoever was going to take it, which is the exact outcome this tool exists to
# prevent. The asymmetry decides it - a junk project is clutter, a deleted real
# hold is a re-opened vulnerability. Anything we created and did not want is
# logged with its id for a human to remove by hand.
# Neither lane's failure: the approvals row contradicts itself, so we never
# reached a registrar or a platform at all.
ROW_STATUSES = {"VIA_MISMATCH"}
ALL_STATUSES = DOMAIN_STATUSES | PLATFORM_STATUSES | ROW_STATUSES

# s4_takeover's verdict.claimable["via"] names the mechanism the PIPELINE
# judged, and the lane it implies. The row still has to say WHAT to acquire -
# `via` cannot supply a domain or a slot - so this validates the routing rather
# than replacing it. A row whose `via` disagrees with its shape is a bug in
# whatever wrote the approvals file, and picking a lane anyway is how you spend
# money on the wrong thing; it is rejected instead.
VIA_LANES = {"rdap": "domain", "custom_domain": "platform", "tenant_slot": "platform"}


def _via_conflict(row):
    """Why this row's `via` cannot be trusted, or None if it is fine (absent
    `via` included - the field is optional, and older approvals files predate
    it)."""
    via = row.get("via")
    if via is None:
        return None
    if via not in VIA_LANES:
        return f"unknown via {via!r} - expected one of {sorted(VIA_LANES)}"
    lane = "domain" if "domain" in row else "platform"
    if VIA_LANES[via] != lane:
        return f"via {via!r} implies the {VIA_LANES[via]} lane, but the row is a {lane} row"
    return None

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
# No money changes hands claiming a tenant slot, so ACQUIRE_MAX_*_CAP has
# nothing to bind - a per-platform TokenBucket paces creation instead (same
# primitive stage 4 uses to pace RDAP per registry). Volume is unbounded.
ACQUIRE_PLATFORM_CLAIM_RATE = float(os.environ.get("ACQUIRE_PLATFORM_CLAIM_RATE", "1"))
NAMECHEAP_API_USER = os.environ.get("NAMECHEAP_API_USER")
NAMECHEAP_API_KEY = os.environ.get("NAMECHEAP_API_KEY")
NAMECHEAP_USERNAME = os.environ.get("NAMECHEAP_USERNAME")
NAMECHEAP_CLIENT_IP = os.environ.get("NAMECHEAP_CLIENT_IP")
VERCEL_TOKEN = os.environ.get("VERCEL_TOKEN")
RAILWAY_TOKEN = os.environ.get("RAILWAY_TOKEN")
# A Railway service lives inside a project and environment - both are
# per-account config, not per-target, so they are read once here rather than
# threaded through every approvals row.
RAILWAY_PROJECT_ID = os.environ.get("RAILWAY_PROJECT_ID")
RAILWAY_ENVIRONMENT_ID = os.environ.get("RAILWAY_ENVIRONMENT_ID")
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


class ConfigError(Exception):
    """Credentials the batch needs are missing. Raised before any client is
    built, so nothing is called and nothing is written."""


def _missing(names):
    """Which of these module-level settings are unset or blank. Reads the
    module attributes, not os.environ, because that is what the clients
    actually get handed."""
    return [n for n in names if not (globals().get(n) or "").strip()]


NAMECHEAP_VARS = ["NAMECHEAP_API_USER", "NAMECHEAP_API_KEY",
                  "NAMECHEAP_USERNAME", "NAMECHEAP_CLIENT_IP"]
RAILWAY_VARS = ["RAILWAY_TOKEN", "RAILWAY_PROJECT_ID", "RAILWAY_ENVIRONMENT_ID"]
VERCEL_VARS = ["VERCEL_TOKEN"]
REGISTRANT_VARS = ["ACQUIRE_REGISTRANT_" + n for n in
                   ["FIRST_NAME", "LAST_NAME", "EMAIL", "PHONE", "ADDRESS",
                    "CITY", "STATE", "POSTAL_CODE", "COUNTRY"]]
# The env var and the module constant differ in name for the registrant
# fields only (ACQUIRE_REGISTRANT_CITY -> REGISTRANT_CITY).
_REGISTRANT_ATTRS = [n[len("ACQUIRE_"):] for n in REGISTRANT_VARS]


def preflight(approved, dry_run, has_registrar_client=False,
              has_vercel_client=False, has_railway_client=False):
    """Check the credentials THIS batch needs, once, before anything runs.

    Without it a misconfigured live run makes one doomed authenticated call
    per row and writes a log of identical CLAIM_FAILED reasons - 135 of them
    for the reference Railway batch. Only what the batch uses is checked: a
    Railway-only file needs no registrar credentials, and a dry run needs no
    platform token because no platform client is ever built (see main).

    A caller that passes its own client has already solved auth its own way,
    so that lane is not checked. Raises ConfigError naming every missing
    setting at once, rather than one per run.
    """
    domain_rows = [r for r in approved if "domain" in r]
    platform = [r for r in approved if "domain" not in r]
    missing = []

    # The getList reconcile runs in BOTH modes, so a domain row needs registrar
    # credentials even for a dry run.
    if domain_rows and not has_registrar_client:
        missing += _missing(NAMECHEAP_VARS)
        # domains.create is the only caller of the contact, and only a live
        # run reaches it.
        if not dry_run:
            missing += ["ACQUIRE_" + a for a in _missing(_REGISTRANT_ATTRS)]

    if not dry_run:
        if not has_vercel_client and any(r.get("platform") == "vercel" for r in platform):
            missing += _missing(VERCEL_VARS)
        # A custom-domain Railway row logs MECHANISM_UNSUPPORTED without a
        # client, exactly as main gates it - it needs no token.
        if not has_railway_client and any(
                r.get("platform") == "railway" and not r.get("custom_domain")
                for r in platform):
            missing += _missing(RAILWAY_VARS)

    if missing:
        raise ConfigError(
            "not configured for this batch - set: " + ", ".join(sorted(set(missing))))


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


class VercelError(Exception):
    pass


class VercelClient:
    """Vercel REST API, over an INJECTED http_client (an httpx.Client-shaped
    object exposing .request(method, url, headers=, json=) -> a response with
    .status_code and .json()) so tests drive every call with recorded
    fixtures and never reach the network. Real usage passes an httpx.Client.
    """

    BASE_URL = "https://api.vercel.com"

    def __init__(self, http_client, token):
        self._http = http_client
        self._token = token

    def _call(self, method, path, json_body=None):
        resp = self._http.request(method, f"{self.BASE_URL}{path}",
                                  headers={"Authorization": f"Bearer {self._token}"},
                                  json=json_body)
        if resp.status_code == 204:
            return {}
        data = resp.json()
        if resp.status_code >= 400:
            message = (data.get("error") or {}).get("message") or f"HTTP {resp.status_code}"
            raise VercelError(message)
        return data

    def create_project(self, name):
        return self._call("POST", "/v9/projects", {"name": name})

    def list_domains(self, project_id):
        """The hostnames Vercel actually assigned this project - checked for
        an EXACT match on the target, because a create can succeed while
        handing back a different alias (e.g. <label>-<yourteam>.vercel.app)."""
        data = self._call("GET", f"/v9/projects/{project_id}/domains")
        return [d["name"] for d in data.get("domains", [])]

    def attach_domain(self, project_id, domain):
        """The dangling-custom-domain mechanism: attach an approved domain
        already CNAME'd at Vercel to a fresh project."""
        return self._call("POST", f"/v10/projects/{project_id}/domains", {"name": domain})

    def deploy_placeholder(self, project_id, name, vercel_json):
        """A single vercel.json file, deployed as-is - the server-side
        rewrite that proxies the target hostname to the sinkhole."""
        files = [{"file": "vercel.json", "data": json.dumps(vercel_json)}]
        return self._call("POST", "/v13/deployments",
                          {"name": name, "project": project_id, "target": "production",
                           "files": files})


def _default_vercel_client():
    return VercelClient(httpx.Client(), token=VERCEL_TOKEN)


class RailwayError(Exception):
    pass


class RailwayClient:
    """Railway's GraphQL API (one endpoint, every call a POST), over an
    INJECTED http_client (an httpx.Client-shaped object exposing
    .post(url, headers=, json=) -> a response with .json()) so tests drive
    every call with recorded fixtures and never reach the network. Real
    usage passes an httpx.Client.
    """

    BASE_URL = "https://backboard.railway.app/graphql/v2"

    def __init__(self, http_client, token, project_id, environment_id):
        self._http = http_client
        self._token = token
        self._project_id = project_id
        self._environment_id = environment_id

    def _call(self, query, variables):
        resp = self._http.post(self.BASE_URL,
                               headers={"Authorization": f"Bearer {self._token}"},
                               json={"query": query, "variables": variables})
        data = resp.json()
        errors = data.get("errors")
        if errors:
            raise RailwayError(errors[0].get("message") or "unknown error")
        return data["data"]

    def create_service(self, name):
        data = self._call(
            "mutation($input: ServiceCreateInput!) { "
            "serviceCreate(input: $input) { id name } }",
            {"input": {"projectId": self._project_id, "environmentId": self._environment_id,
                       "name": name, "source": {"image": "nginx:alpine"}}})
        return data["serviceCreate"]

    def create_domain(self, service_id):
        """The tenant-slot mechanism itself: request a generated domain for
        the service and read back what Railway actually assigned - required
        because nothing in the docs states whether it always matches the
        requested service name (platforms.json's claim_tenant_slot caveat)."""
        data = self._call(
            "mutation($input: ServiceDomainCreateInput!) { "
            "serviceDomainCreate(input: $input) { domain } }",
            {"input": {"serviceId": service_id, "environmentId": self._environment_id}})
        return data["serviceDomainCreate"]["domain"]

    def deploy_placeholder(self, service_id, nginx_conf):
        """ponytail: models "config only, no application code" as one
        variableUpsert carrying the rendered nginx conf plus a redeploy -
        real fidelity against how the nginx:alpine image from create_service
        would actually consume it is unverified; tighten once this lane is
        first exercised for real."""
        self._call(
            "mutation($input: VariableUpsertInput!) { variableUpsert(input: $input) }",
            {"input": {"serviceId": service_id, "environmentId": self._environment_id,
                       "name": "NGINX_CONF", "value": nginx_conf}})
        data = self._call(
            "mutation($serviceId: String!, $environmentId: String!) { "
            "serviceInstanceRedeploy(serviceId: $serviceId, environmentId: $environmentId) }",
            {"serviceId": service_id, "environmentId": self._environment_id})
        return data["serviceInstanceRedeploy"]


def _default_railway_client():
    return RailwayClient(httpx.Client(), token=RAILWAY_TOKEN,
                         project_id=RAILWAY_PROJECT_ID, environment_id=RAILWAY_ENVIRONMENT_ID)


# Marks every placeholder response as ours, in BOTH modes. The live check reads
# this header rather than a status code, so "do we hold this slot" stays a
# question about whose deploy is answering - not about what it answers.
HOLD_HEADER = "x-darkhosts-hold"


def _vercel_placeholder_config(slot):
    """vercel.json for the placeholder.

    With no sinkhole deployed, serve a plain 404 for every path: the slot is
    occupied (which is the whole defensive point) and stale MCP clients fail
    closed. Once ACQUIRE_SINKHOLE_URL is set this becomes a server-side
    REWRITE - not a redirect, so an MCP POST arrives intact instead of being
    dropped - with the slot in the destination PATH so the sinkhole identifies
    the source without trusting forwarded headers.

    Switching modes is config plus a redeploy, never a code change.
    """
    if ACQUIRE_SINKHOLE_URL:
        return {"rewrites": [{"source": "/(.*)",
                              "destination": f"{ACQUIRE_SINKHOLE_URL}/vercel/{slot}/$1"}],
                "headers": [{"source": "/(.*)",
                             "headers": [{"key": HOLD_HEADER, "value": slot}]}]}
    return {"routes": [{"src": "/(.*)", "status": 404,
                        "headers": {HOLD_HEADER: slot}}]}


def _live_check(live_client, hostname, slot):
    """Confirm the target hostname is answered by OUR placeholder.

    Checked on the HOLD_HEADER, never on the status code: the no-sinkhole
    placeholder deliberately returns 404, and a 404 is also what an unclaimed
    slot returns - so status alone cannot tell "we hold it" from "nobody does".
    The header can, and it keeps working unchanged when the sinkhole lands and
    the placeholder starts proxying instead.
    """
    try:
        resp = live_client.get(f"https://{hostname}/")
    except Exception:
        return False
    return resp.headers.get(HOLD_HEADER) == slot


def _claim_vercel_slot(row, vercel_client, live_client):
    """Claim procedure (ACQUIRE.md "Tenant slots"): create the project named
    for the whole target label; require the returned domains to contain the
    EXACT target hostname; deploy the placeholder; GET the target hostname and
    confirm our own placeholder answers it.

    Once the exact match passes WE HOLD THE SLOT, and nothing after that point
    can undo it - a failed deploy or an unconfirmed live check reports
    CLAIMED_UNVERIFIED and leaves the hold standing. The project is never
    deleted (see PLATFORM_STATUSES). CLAIM_FAILED means only one thing: we did
    not capture the target hostname.

    A `custom_domain` row is the other supported mechanism - the dangling
    CUSTOM DOMAIN, `claim_custom_domain: true` in ACQUIRE.md's terms - same
    code path, but there is no alias ambiguity to check: we already know
    which domain we attached, so it skips straight to the placeholder.
    """
    result = dict(row)
    slot = row["slot"]
    custom_domain = row.get("custom_domain")
    hostname = custom_domain or f"{slot}.vercel.app"
    project = None
    try:
        project = vercel_client.create_project(slot)
        project_id = project["id"]
        if custom_domain:
            vercel_client.attach_domain(project_id, custom_domain)
        else:
            domains = vercel_client.list_domains(project_id)
            if hostname not in domains:
                raise VercelError(
                    f"exact match failed: {hostname!r} not in returned domains {domains}")
        # From here the slot is ours. Everything below reports, never rolls back.
        result["project_id"] = project_id
        result["hostname"] = hostname
        try:
            vercel_json = _vercel_placeholder_config(slot)
            vercel_client.deploy_placeholder(project_id, slot, vercel_json)
            result["vercel_json"] = vercel_json
            confirmed = _live_check(live_client, hostname, slot)
        except Exception as exc:
            result["status"] = "CLAIMED_UNVERIFIED"
            result["reason"] = f"held, but placeholder deploy failed: {exc}"
            return result
        result["status"] = "CLAIMED" if confirmed else "CLAIMED_UNVERIFIED"
        if not confirmed:
            result["reason"] = "held, but the live check did not see our placeholder"
        return result
    except Exception as exc:
        result["status"] = "CLAIM_FAILED"
        result["reason"] = str(exc)
        if project is not None:
            # Created but did not capture the target: retained, never deleted,
            # and surfaced by id so a human can remove it deliberately.
            result["orphan_project_id"] = project.get("id")
            result["orphan_needs_manual_cleanup"] = True
        return result


def _railway_nginx_config(slot):
    """nginx placeholder config, same two modes as Vercel's.

    No sinkhole: return 404 for every path - slot occupied, clients fail
    closed. Sinkhole set: proxy_pass with the slot in the destination path and
    X-Original-Host, same discipline as the Vercel rewrite. Config only, no
    application code, and flipping modes is a variable change plus a redeploy.
    """
    if ACQUIRE_SINKHOLE_URL:
        body = (f"        proxy_pass {ACQUIRE_SINKHOLE_URL}/railway/{slot}/;\n"
                "        proxy_set_header X-Original-Host $host;\n")
    else:
        body = "        return 404;\n"
    return (
        "server {\n"
        "    listen 8080;\n"
        "    location / {\n"
        f"        add_header {HOLD_HEADER} {slot} always;\n"
        f"{body}"
        "    }\n"
        "}\n"
    )


def _claim_railway_slot(row, railway_client, live_client):
    """Same claim procedure and verification discipline as Vercel's
    (ACQUIRE.md "Claim procedure"): create the service named for the slot,
    require the generated domain to be an EXACT match for
    "<slot>.up.railway.app", deploy the nginx placeholder, GET the target
    hostname and confirm our own placeholder answers it.

    Same rule as Vercel: once the exact match passes the slot is ours and
    nothing after it rolls back. A failed deploy or unconfirmed live check is
    CLAIMED_UNVERIFIED; the service is never deleted."""
    result = dict(row)
    slot = row["slot"]
    hostname = f"{slot}.up.railway.app"
    service = None
    try:
        service = railway_client.create_service(slot)
        service_id = service["id"]
        domain = railway_client.create_domain(service_id)
        if domain != hostname:
            raise RailwayError(
                f"exact match failed: requested {hostname!r}, got {domain!r}")
        # From here the slot is ours. Everything below reports, never rolls back.
        result["service_id"] = service_id
        result["hostname"] = hostname
        try:
            nginx_conf = _railway_nginx_config(slot)
            railway_client.deploy_placeholder(service_id, nginx_conf)
            result["nginx_conf"] = nginx_conf
            confirmed = _live_check(live_client, hostname, slot)
        except Exception as exc:
            result["status"] = "CLAIMED_UNVERIFIED"
            result["reason"] = f"held, but placeholder deploy failed: {exc}"
            return result
        result["status"] = "CLAIMED" if confirmed else "CLAIMED_UNVERIFIED"
        if not confirmed:
            result["reason"] = "held, but the live check did not see our placeholder"
        return result
    except Exception as exc:
        result["status"] = "CLAIM_FAILED"
        result["reason"] = str(exc)
        if service is not None:
            result["orphan_service_id"] = service.get("id")
            result["orphan_needs_manual_cleanup"] = True
        return result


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


# suffix_list_urls=() pins this to the snapshot tldextract ships with: no
# network fetch, so a run is not silently at the mercy of whether a PSL
# download succeeded, and tests stay offline like everything else here.
# include_psl_private_domains=True is the point - the PRIVATE section is what
# names github.io, herokuapp.com and uk.com as suffixes, and those are exactly
# the ones s4_takeover's 8-entry SLD list cannot see.
_PSL = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def _is_bare_public_suffix(domain):
    """True when `domain` is a public suffix with nothing registered in front of
    it - `vercel.app`, `co.za`, `github.io`, `uk.com`.

    s4_takeover._registrable_domain is a last-two-labels rule with an 8-entry
    SLD list. It is right about ccTLDs (abcleitner.stemahead.co.za does give
    stemahead.co.za) and wrong in one specific, expensive direction: handed
    thing.vercel.app it answers `vercel.app`, and handed app.github.io it
    answers `github.io`. Vercel and Railway are saved only because
    platforms.json lists them and stage 4 routes a known slot suffix to
    NOT_APPLICABLE - so the protection is our platform list, not a suffix list,
    and github.io/uk.com have no such cover.

    A refusal, not a correction: we do not try to guess the real registrable
    name, because a row that resolved to a bare suffix has already told us the
    approval was built on a bad boundary and the rest of it cannot be trusted
    either. Namecheap would refuse the purchase anyway - this just fails with a
    reason instead of an opaque REGISTRAR_ERROR, and before spending a call.

    Not complete on its own: PSL's private section does not list
    up.railway.app, so `a.up.railway.app` still reduces to railway.app here.
    platforms.json covers that one. This closes the gap between the two lists,
    it does not replace either.
    """
    return not _PSL(domain).domain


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
        result["reason"] = "the getList reconcile failed, so the held-set is unknown"
        return result
    if domain in held:
        result["status"] = "ALREADY_HELD"
        return result
    if _is_bare_public_suffix(domain):
        result["status"] = "NOT_A_REGISTRABLE_DOMAIN"
        result["reason"] = f"{domain!r} is a public suffix, not a name anyone can register"
        return result
    try:
        quote = registrar.quote(domain)
    except Exception as exc:
        result["status"] = "REGISTRAR_ERROR"
        result["reason"] = f"quote failed: {exc}"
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
    except Exception as exc:
        # The registrar's own words, verbatim. A ccTLD that needs extended
        # attributes we do not send (.co.za wants registrant type and an ID
        # number) fails HERE, having passed every gate - domains.check does
        # not enforce eligibility, so the row looks buyable right up to the
        # create. Distinguishing that from an auth failure or a network blip
        # is the difference between a fixable row and a mystery, and these
        # are handled by hand.
        result["status"] = "REGISTRAR_ERROR"
        result["reason"] = f"create failed: {exc}"
        return result
    spent[0] += price
    result["status"] = "PURCHASED"
    # ponytail: naive year-add (breaks on a Feb-29 `now`, once every 4 years);
    # switch to dateutil.relativedelta if that ever actually fires.
    result["expires_at"] = now.replace(year=now.year + HOLD_YEARS).isoformat()
    result["whois_privacy"] = "ON"
    result["auto_renew"] = "OFF"
    # Registration IS the hold; routing is a separate, later concern. But NOT
    # writing records is not the same as writing none: create() sends no
    # Nameservers, so a fresh domain sits on the registrar's default DNS and
    # its PARKING PAGE answers - ads, served to whatever stale MCP clients are
    # still calling a name we hold defensively. So with no sinkhole deployed we
    # explicitly clear the zone instead of leaving it alone: no records, name
    # resolves to nothing, clients fail closed. Records get written on a later
    # run once the IP exists.
    records = _sinkhole_records(domain, observed_names) if ACQUIRE_SINKHOLE_IP else []
    try:
        registrar.set_hosts(domain, records)
        result["dns_records"] = records
        if not records:
            result["dns_records_pending"] = True
    except Exception:
        result["dns_write_failed"] = True
    return result


def _process_platform_row(row, dry_run):
    """The fallback for every platform row that isn't a real, live Vercel or
    Railway claim: --dry-run (no client is ever exercised in a dry run), and
    any other platform this lane doesn't claim at all."""
    result = dict(row)
    result["status"] = "DRY_RUN" if dry_run else "PLATFORM_ERROR"
    return result


async def _process_platform_rows(platform_rows, dry_run, vercel_client, railway_client,
                                  live_client, rate, time_fn, sleep_fn):
    """A live Vercel or Railway row is paced through its OWN per-platform
    TokenBucket, keyed on `row["platform"]`, so one platform's pace never
    borrows from another's. A Railway CUSTOM-domain row is a documented dead
    end (platforms.json claim_custom_domain: false) and logs
    MECHANISM_UNSUPPORTED without ever touching a bucket or a client. Every
    other row (dry-run, no client, or a platform this lane doesn't claim)
    falls straight through to the old DRY_RUN/PLATFORM_ERROR path.
    """
    buckets = {}
    results = []
    for row in platform_rows:
        platform = row.get("platform")
        if platform == "railway" and row.get("custom_domain"):
            result = dict(row)
            result["status"] = "MECHANISM_UNSUPPORTED"
            results.append(result)
        elif platform == "vercel" and vercel_client is not None and not dry_run:
            bucket = buckets.setdefault(
                "vercel", TokenBucket(rate, time_fn=time_fn, sleep_fn=sleep_fn))
            async with bucket:
                results.append(_claim_vercel_slot(row, vercel_client, live_client))
        elif platform == "railway" and railway_client is not None and not dry_run:
            bucket = buckets.setdefault(
                "railway", TokenBucket(rate, time_fn=time_fn, sleep_fn=sleep_fn))
            async with bucket:
                results.append(_claim_railway_slot(row, railway_client, live_client))
        else:
            results.append(_process_platform_row(row, dry_run))
    return results


def main(approvals_path, dry_run=True, registrar_client=None, now=None,
         vercel_client=None, railway_client=None, live_client=None,
         platform_time_fn=None, platform_sleep_fn=None):
    repo = os.path.dirname(os.path.abspath(__file__))
    # Overridable so a test can run against a fixture approvals file and a
    # tmpdir log, same knob shape as DARKHOSTS_WATCH_DIR.
    acquire_dir = os.environ.get("DARKHOSTS_ACQUIRE_DIR") or os.path.join(repo, "acquire")
    snapshot_root = os.environ.get("DARKHOSTS_SNAPSHOT_DIR") or os.path.join(repo, "snapshots")
    now = now or datetime.date.today()
    approved = sorted(rows(approvals_path, "approvals"), key=_sort_key)

    # Settled before anything else: a self-contradicting row must not cause a
    # registrar reconcile or a platform client to be built on its behalf.
    conflicts = {i: _via_conflict(r) for i, r in enumerate(approved)}
    conflicts = {i: why for i, why in conflicts.items() if why}
    approved_ok = [r for i, r in enumerate(approved) if i not in conflicts]

    preflight(approved_ok, dry_run,
              has_registrar_client=registrar_client is not None,
              has_vercel_client=vercel_client is not None,
              has_railway_client=railway_client is not None)

    domain_rows = [r for r in approved_ok if "domain" in r]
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

    has_vercel_rows = any(r.get("platform") == "vercel" for r in approved_ok if "domain" not in r)
    # A custom-domain Railway row never needs a client at all - it always
    # logs MECHANISM_UNSUPPORTED - so only a tenant-slot row counts here.
    has_railway_rows = any(r.get("platform") == "railway" and not r.get("custom_domain")
                           for r in approved_ok if "domain" not in r)
    if (has_vercel_rows or has_railway_rows) and not dry_run and live_client is None:
        live_client = httpx.Client()
    if has_vercel_rows and not dry_run and vercel_client is None:
        vercel_client = _default_vercel_client()
    if has_railway_rows and not dry_run and railway_client is None:
        railway_client = _default_railway_client()

    spent = [0.0]
    processed = [None] * len(approved)
    platform_indices, platform_rows = [], []
    for i, row in enumerate(approved):
        if i in conflicts:
            processed[i] = dict(row, status="VIA_MISMATCH", reason=conflicts[i])
        elif "domain" in row:
            processed[i] = _process_domain_row(row, dry_run, registrar_client, held,
                                               spent, now, observed_names)
        else:
            platform_indices.append(i)
            platform_rows.append(row)

    if platform_rows:
        platform_results = asyncio.run(_process_platform_rows(
            platform_rows, dry_run, vercel_client, railway_client, live_client,
            ACQUIRE_PLATFORM_CLAIM_RATE, platform_time_fn, platform_sleep_fn))
        for i, result in zip(platform_indices, platform_results):
            processed[i] = result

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
    try:
        main(a.approvals, dry_run=not a.live)
    except ConfigError as exc:
        sys.exit(str(exc))
