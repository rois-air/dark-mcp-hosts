"""RDAP registration lookup - Lane A of the stage 4 takeover verdict.

RDAP is passive: registries have no incentive to act on a lookup, but every
outbound request still carries a contact User-Agent and is throttled. Many
ccTLDs/registries have no RDAP service at all - those must never be reported
UNREGISTERED, so the TLD's RDAP base URL is resolved from IANA's bootstrap
registry first and only queried when one exists.
"""
import dns.exception
import dns.resolver

from . import config
from .util_net import TokenBucket

REGISTERED = "REGISTERED"
UNREGISTERED = "UNREGISTERED"
INCONCLUSIVE = "INCONCLUSIVE"

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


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
                 resolver=None):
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
    """
    bucket = bucket or TokenBucket(config.HTTP_RATE_LIMIT)
    headers = {"User-Agent": config.user_agent_for(contact)}

    async def _get(url):
        async with bucket:
            return await client.get(url, headers=headers)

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
            return INCONCLUSIVE
        # ...but only once the TLD is known to exist. Unregistrable is not
        # the same as unregistered, and only INCONCLUSIVE says so honestly.
        if await _tld_is_delegated(tld, resolver) is not True:
            return INCONCLUSIVE
        return await _dns_registration_status(registrable_domain, resolver)

    try:
        resp = await _get(f"{base}/domain/{registrable_domain}")
    except Exception:
        return INCONCLUSIVE

    if resp.status_code == 404:
        return UNREGISTERED
    if resp.status_code == 200:
        return REGISTERED
    return INCONCLUSIVE
