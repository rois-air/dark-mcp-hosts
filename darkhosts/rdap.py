"""RDAP registration lookup - Lane A of the stage 4 takeover verdict.

RDAP is passive: registries have no incentive to act on a lookup, but every
outbound request still carries a contact User-Agent and is throttled. Many
ccTLDs/registries have no RDAP service at all - those must never be reported
UNREGISTERED, so the TLD's RDAP base URL is resolved from IANA's bootstrap
registry first and only queried when one exists.
"""
from . import config
from .util_net import TokenBucket

REGISTERED = "REGISTERED"
UNREGISTERED = "UNREGISTERED"
INCONCLUSIVE = "INCONCLUSIVE"

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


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


async def lookup(registrable_domain, client, contact, bootstrap=None, bucket=None):
    """Return REGISTERED / UNREGISTERED / INCONCLUSIVE for `registrable_domain`
    (an eTLD+1, e.g. "example.com").

    `client` is an injected async HTTP client (httpx.AsyncClient-shaped).
    `bootstrap` is the IANA dns.rdap.json bootstrap registry; inject it in
    tests (or pass a pre-fetched one across many lookups) to avoid re-
    fetching it on every call. `bucket` is an injected TokenBucket-shaped
    async context manager for throttling.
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
        return INCONCLUSIVE

    try:
        resp = await _get(f"{base}/domain/{registrable_domain}")
    except Exception:
        return INCONCLUSIVE

    if resp.status_code == 404:
        return UNREGISTERED
    if resp.status_code == 200:
        return REGISTERED
    return INCONCLUSIVE
