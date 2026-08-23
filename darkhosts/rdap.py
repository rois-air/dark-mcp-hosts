"""RDAP registration lookup - Lane A of the stage 4 takeover verdict.

RDAP is passive: registries have no incentive to act on a lookup, but every
outbound request still carries a contact User-Agent and is throttled. Many
ccTLDs/registries have no RDAP service at all - those must never be reported
UNREGISTERED, so the TLD's RDAP base URL is resolved from IANA's bootstrap
registry first and only queried when one exists.

`lookup()` answers one of four strings and that is deliberately all it answers -
every caller and every cache entry is keyed on it. A registry's 200 carries more
than that, though (RFC 9083 `status` and `events`), and one thing it carries is
the difference between a domain that is simply held and one that is 5-35 days
from dropping. That is parsed here too and handed back through the optional
`details` out-parameter; see parse_domain / lifecycle.
"""
import datetime
import re

import dns.exception
import dns.resolver

from . import config
from .util_net import TokenBucket

REGISTERED = "REGISTERED"
UNREGISTERED = "UNREGISTERED"
INCONCLUSIVE = "INCONCLUSIVE"
# Deliberately not asked, as opposed to asked-and-unclear. A name that resolves
# cannot have an unregistered apex (nothing resolves under one), so RDAP on it
# is a guaranteed REGISTERED carrying no information. Recording that as
# INCONCLUSIVE would misreport a choice as a failure.
NOT_APPLICABLE = "NOT_APPLICABLE"
# Distinct from NOT_APPLICABLE: that one means "a registry answer would carry
# no information" (the name resolves). This one means the opposite - a lookup
# would have been informative, but stage 4 never had a name to ask about (the
# DEAD_A_RECORD target-level stub row: no dark host, nothing was judged).
# NEVER returned by lookup() itself - it is only assigned by a caller that
# skipped calling it, never a possible outcome of actually calling it. See T27.
NOT_ASKED = "NOT_ASKED"

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

# EPP lifecycle states (RFC 5731 §2.3, carried in RFC 9083's `status` array) that
# end with the name leaving the registry unless the registrant pays. A domain in
# either is ALREADY out of the zone, so it reads NXDOMAIN and lands in our dark
# population - but RDAP still answers 200 with a domain object, so the four-value
# status calls it REGISTERED and, until now, everything that made it interesting
# was thrown away.
#
# Deliberately NOT in here: `client hold` / `server hold` (a suspension, and the
# registrant can have it lifted), `inactive` (no nameservers - a configuration
# state, not a countdown), and `pending transfer` (changes who holds it, not
# whether it is held). Only redemption and pendingDelete are one-way trips.
_PENDING_RELEASE_STATUSES = {
    "redemption period": "redemption_period",
    "pending delete": "pending_delete",
}


def _canonical(value):
    """Fold one EPP status / event action onto RFC 9083's spelling: lowercase,
    space-separated. Servers are inconsistent - the same state arrives as
    "redemptionPeriod", "redemption period", "Redemption Period" and
    (rarely) "redemption-period" - and a set lookup on the raw string silently
    misses three of the four.
    """
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(value))
    return " ".join(spaced.replace("_", " ").replace("-", " ").lower().split())


def parse_domain(payload):
    """The lifecycle-bearing parts of an RFC 9083 domain object, or {} if there
    is nothing usable in it.

    Both arrays are optional in the RFC and plenty of registries omit them, so
    an empty `epp_statuses`/`events` is a normal answer and not an error. Every
    lookup goes through here, including ones that answer 200 with HTML or with a
    JSON array - hence the isinstance guards rather than trusting the shape.
    """
    if not isinstance(payload, dict):
        return {}
    raw_statuses = payload.get("status")
    statuses = sorted({_canonical(s) for s in raw_statuses if s}) if isinstance(
        raw_statuses, list) else []
    events = {}
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action, date = event.get("eventAction"), event.get("eventDate")
        if action and date:
            # First occurrence wins: registries occasionally repeat an action
            # (e.g. two `last changed`), and the first is the one they listed.
            events.setdefault(_canonical(action).replace(" ", "_"), str(date))
    return {"epp_statuses": statuses, "events": events}


def _is_past(date_text, now):
    try:
        when = datetime.datetime.fromisoformat(str(date_text))
    except ValueError:
        return False  # an unparseable date is not evidence of anything
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)  # servers that omit the offset
    return when < now


def pending_release_reasons(parsed, now=None):
    """Why this REGISTERED domain looks like it is on its way to becoming
    available. Sorted list; empty means "nothing observed", which is NOT the
    same as "will not drop" - we only see what this registry chose to publish,
    and many publish neither array.

    `expiration_passed` is the weakest of the three and is reported as exactly
    what it is: the expiration date the registry published is in the past. Most
    such domains have simply been renewed (the registry updates the date late,
    or the record is stale); it is a reason to look, never a reason to plan.
    Redemption and pendingDelete are stronger - both are registry-declared
    positions in the delete lifecycle - but even they can end in a restore.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    reasons = {_PENDING_RELEASE_STATUSES[s]
               for s in parsed.get("epp_statuses") or []
               if s in _PENDING_RELEASE_STATUSES}
    expiration = (parsed.get("events") or {}).get("expiration")
    if expiration and _is_past(expiration, now):
        reasons.add("expiration_passed")
    return sorted(reasons)


def lifecycle(parsed, now=None):
    """The stage-4 shape: what the registry said, plus the one derived signal.

    None when no domain object was parsed at all (not asked, not a 200, answered
    from a previous run's cache) - deliberately distinct from a parsed response
    whose arrays were empty, which is a registry telling us it publishes nothing.
    """
    if not parsed:
        return None
    reasons = pending_release_reasons(parsed, now)
    return {
        "epp_statuses": parsed.get("epp_statuses", []),
        "events": parsed.get("events", {}),
        # The named signal. Exactly `reasons != []`, carried as its own boolean
        # so a consumer can filter on one key without knowing the vocabulary.
        "pending_release": bool(reasons),
        "pending_release_reasons": reasons,
    }


async def _dns_registration_status(registrable_domain, resolver):
    """Fallback for TLDs with no RDAP service: ask DNS whether the registrable
    domain is delegated. A registered domain has NS at the registry; an
    unregistered one returns NXDOMAIN. This is the same NS/SOA probe used to
    calibrate .ninja by hand, now automatic. DNS-only, no new dependency.

    ponytail: a registered-but-undelegated domain (no NS set) reads as
    UNREGISTERED here — rare, and the caller keeps RDAP as the primary source;
    this only runs when RDAP can't answer at all. SERVFAIL/timeout -> INCONCLUSIVE.
    """
    try:
        answer = await resolver.resolve(registrable_domain, "NS")
        return REGISTERED if answer else UNREGISTERED
    except dns.resolver.NXDOMAIN:
        return UNREGISTERED
    except dns.resolver.NoAnswer:
        # The name exists (holds other records) but has no NS at this level —
        # it is registered, just not the apex we expected. Treat as REGISTERED.
        return REGISTERED
    except (dns.exception.Timeout, dns.resolver.NoNameservers):
        return INCONCLUSIVE
    except Exception:
        return INCONCLUSIVE


async def _tld_is_delegated(tld, resolver):
    """Is `tld` in the DNS root at all? True / False / None (couldn't tell).

    Absence from the IANA RDAP bootstrap only means "no RDAP service", which
    is true of many perfectly registrable ccTLDs. A name whose TLD does not
    exist is a different animal: nothing under `.proxy` or `.local` can ever
    be registered, because there is no registry to register it with. Both
    cases hand _dns_registration_status the same NXDOMAIN, so ask the root
    once and tell them apart before reading NXDOMAIN as "free".
    """
    try:
        return bool(await resolver.resolve(tld, "NS"))
    except dns.resolver.NXDOMAIN:
        return False
    except dns.resolver.NoAnswer:
        # Delegated, just no NS at this exact query - still a real TLD.
        return True
    except Exception:
        return None


async def fetch_bootstrap(client, contact, bucket=None):
    """Fetch the IANA RDAP bootstrap registry ONCE so many lookups can share it.

    Returns the parsed registry, or {} on any failure (every lookup then resolves
    INCONCLUSIVE — never a false UNREGISTERED). Fetch this at the top of a batch
    and pass it into lookup(bootstrap=...) so the registry isn't re-fetched per
    domain.
    """
    bucket = bucket or TokenBucket(config.HTTP_RATE_LIMIT)
    headers = {"User-Agent": config.user_agent_for(contact)}
    try:
        async with bucket:
            resp = await client.get(BOOTSTRAP_URL, headers=headers)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return {}


def _base_url_for_tld(tld, bootstrap):
    for tlds, urls in bootstrap.get("services", []):
        if tld in tlds and urls:
            return urls[0].rstrip("/")
    return None


async def lookup(registrable_domain, client, contact, bootstrap=None, bucket=None,
                 resolver=None, throttle=None, cache=None, max_age_days=None,
                 details=None):
    """Return REGISTERED / UNREGISTERED / INCONCLUSIVE for `registrable_domain`
    (an eTLD+1, e.g. "example.com").

    `client` is an injected async HTTP client (httpx.AsyncClient-shaped).
    `bootstrap` is the IANA dns.rdap.json bootstrap registry; inject it in
    tests (or pass a pre-fetched one across many lookups) to avoid re-
    fetching it on every call. `bucket` is an injected TokenBucket-shaped
    async context manager for throttling. `resolver` is an optional
    dns.asyncresolver-shaped resolver; when the TLD has no RDAP service and a
    resolver is given, registration is settled by an NS/SOA lookup instead of
    giving up as INCONCLUSIVE. Pass no resolver to keep the RDAP-only behaviour.

    `throttle` is a RegistryThrottle applying a per-endpoint cap on top of the
    global one; pass ONE across a batch so pacing holds across lookups. Without
    it the single `bucket` is used, which is the old global-only behaviour and
    is not safe at de-gated volume. `cache` is an RdapCache; `max_age_days`
    overrides its per-status TTL - pass 0 for a DNS-dark name, which must never
    be answered from cache.

    `details` is an optional dict this fills in with parse_domain()'s output when
    a registry answers 200 with a domain object. An out-parameter rather than a
    second return value on purpose: the four-value string IS this function's
    contract, every caller and cache entry is keyed on it, and widening the
    return type to a tuple would have touched all of them to deliver something
    only stage 4 reads. Left untouched (so, empty) whenever there is no domain
    object to parse.
    """
    if cache is not None:
        hit = cache.get(registrable_domain, max_age_days)
        if hit is not None:
            if details is not None:
                # Only this process's lookups carry detail - see RdapCache.details.
                details.update(cache.details_for(registrable_domain))
            return hit
        # A cache miss is a promise to go ask, and asking crosses an await
        # point - so two coroutines can both see this miss before either one
        # has recorded an answer. Serialise on a per-domain lock (unrelated
        # domains are unaffected) and re-check the cache once inside it: the
        # coroutine that loses the race for the lock finds the winner's
        # answer already there and never touches the network.
        async with cache.lock_for(registrable_domain):
            hit = cache.get(registrable_domain, max_age_days)
            if hit is not None:
                if details is not None:
                    details.update(cache.details_for(registrable_domain))
                return hit
            return await _ask_registry(registrable_domain, client, contact,
                                       bootstrap, bucket, resolver, throttle,
                                       cache, details)

    return await _ask_registry(registrable_domain, client, contact, bootstrap,
                               bucket, resolver, throttle, cache, details)


async def _ask_registry(registrable_domain, client, contact, bootstrap, bucket,
                        resolver, throttle, cache, details):
    """The actual RDAP/DNS round-trip for `lookup()`, run under the caller's
    per-domain lock when a cache is in play. Split out so that lock scope is
    obvious at the lookup() call site rather than buried mid-function.
    """
    bucket = bucket or TokenBucket(config.HTTP_RATE_LIMIT)
    headers = {"User-Agent": config.user_agent_for(contact)}

    async def _get(url):
        # Per-endpoint pacing when a throttle is supplied, global-only otherwise.
        async with (throttle.for_url(url) if throttle is not None else bucket):
            return await client.get(url, headers=headers)

    def _done(status, parsed=None):
        """Every decision about the DOMAIN lands in the cache. A bootstrap
        failure does not - that is a fact about our fetch, not about the name.
        """
        if cache is not None:
            cache.put(registrable_domain, status, parsed)
            cache.mark_asked(registrable_domain)
        if parsed and details is not None:
            details.update(parsed)
        return status

    if bootstrap is None:
        try:
            resp = await _get(BOOTSTRAP_URL)
            resp.raise_for_status()
            bootstrap = resp.json()
        except Exception:
            return INCONCLUSIVE

    tld = registrable_domain.rsplit(".", 1)[-1]
    base = _base_url_for_tld(tld, bootstrap)
    if base is None:
        # No RDAP for this TLD. Fall back to a DNS delegation check when a
        # resolver is available; otherwise stay INCONCLUSIVE (never guess).
        if resolver is None:
            return _done(INCONCLUSIVE)
        # ...but only once the TLD is known to exist. Unregistrable is not
        # the same as unregistered, and only INCONCLUSIVE says so honestly.
        if await _tld_is_delegated(tld, resolver) is not True:
            return _done(INCONCLUSIVE)
        return _done(await _dns_registration_status(registrable_domain, resolver))

    try:
        resp = await _get(f"{base}/domain/{registrable_domain}")
    except Exception:
        return _done(INCONCLUSIVE)

    if resp.status_code == 404:
        return _done(UNREGISTERED)
    if resp.status_code == 200:
        try:
            parsed = parse_domain(resp.json())
        except Exception:
            # A 200 that is not JSON still answers the registration question -
            # it just answers no other one. Never let the body cost us a status.
            parsed = {}
        return _done(REGISTERED, parsed)
    return _done(INCONCLUSIVE)
