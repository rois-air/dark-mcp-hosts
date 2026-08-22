"""Networking helpers shared by every stage: retry/backoff, a throttle, and
the one DNS resolver constructor."""
import asyncio
import logging
from urllib.parse import urlsplit
import random
import time

import dns.asyncresolver

from . import config

logger = logging.getLogger(__name__)


def retry_with_backoff(fn, retries=None, base_delay=1.0, sleep=time.sleep):
    """Call fn() (a zero-arg callable), retrying on exception with exponential
    backoff plus jitter. Raises the last exception once retries are exhausted.
    `sleep` is injectable so tests never wait on real time.
    """
    retries = retries or config.RETRY_MAX
    for attempt in range(retries):
        try:
            return fn()
        except Exception:
            if attempt == retries - 1:
                raise
            sleep(base_delay * (2 ** attempt) + random.uniform(0, base_delay))


class TokenBucket:
    """Global rate limiter usable as `async with bucket:`.

    time_fn/sleep_fn are injectable so tests can run on a fake clock instead
    of sleeping in real time.
    """

    def __init__(self, rate_per_sec, *, time_fn=None, sleep_fn=None):
        self._min_interval = 1.0 / rate_per_sec
        self._time_fn = time_fn or (lambda: asyncio.get_event_loop().time())
        self._sleep_fn = sleep_fn or asyncio.sleep
        self._lock = asyncio.Lock()
        self._last = None

    async def __aenter__(self):
        async with self._lock:
            now = self._time_fn()
            if self._last is not None:
                wait = self._last + self._min_interval - now
                if wait > 0:
                    await self._sleep_fn(wait)
                    now = self._time_fn()
            self._last = now
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

class RegistryThrottle:
    """A global cap AND a per-endpoint cap, because a global bucket alone lets
    one endpoint absorb the entire rate.

    Measured on this census: de-gating stage 4 means 21,933 registrable domains
    across 444 TLDs, but .com alone is 8,753 of them (39.9%) and every one of
    those resolves to a single Verisign RDAP endpoint. Under the old global-only
    bucket nothing prevented 40 req/s landing on that one server - polite in
    aggregate, abusive to the host actually receiving it.

    Buckets are created per endpoint on first use and kept, so the pacing holds
    across every lookup in a run rather than resetting per call.
    """

    def __init__(self, global_rate, per_endpoint_rate, **kw):
        self._global = TokenBucket(global_rate, **kw)
        self._rate = per_endpoint_rate
        self._kw = kw
        self._endpoints = {}

    def endpoints(self):
        """Which endpoints this throttle has paced - for logging and tests."""
        return sorted(self._endpoints)

    def for_url(self, url):
        """An async context manager that satisfies BOTH caps for `url`."""
        endpoint = urlsplit(url).netloc or url
        bucket = self._endpoints.get(endpoint)
        if bucket is None:
            bucket = self._endpoints[endpoint] = TokenBucket(self._rate, **self._kw)
        return _BothBuckets(bucket, self._global)


class _BothBuckets:
    """Narrowest cap first, then the global one - a total order over the two,
    so concurrent lookups to different endpoints can never wedge each other.
    """

    def __init__(self, endpoint, global_bucket):
        self._endpoint = endpoint
        self._global = global_bucket

    async def __aenter__(self):
        await self._endpoint.__aenter__()
        await self._global.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self._global.__aexit__(exc_type, exc, tb)
        await self._endpoint.__aexit__(exc_type, exc, tb)
        return False


def make_resolver():
    """The one resolver constructor. Three call sites each built a bare
    Resolver(), which meant the census inherited /etc/resolv.conf and no part of
    the code or the output could say which nameserver actually answered - see
    config.DNS_NAMESERVERS for why that matters.
    """
    resolver = dns.asyncresolver.Resolver()
    if config.DNS_NAMESERVERS:
        resolver.nameservers = list(config.DNS_NAMESERVERS)
    return resolver


def warn_if_no_nxdomain(statuses):
    """Sanity-check the RESOLVER, not the names.

    A resolver that synthesises answers makes every name resolve, so the dark
    lane comes back empty and the run looks like a clean census that simply
    found nothing. Nothing else in the output distinguishes those two.

    Warns and returns the counts; never raises. A small all-live seed is
    legitimate, and aborting a multi-hour census on a heuristic would cost more
    than the blindness it guards against.
    """
    statuses = list(statuses)
    nxdomain = sum(1 for s in statuses if s == "NXDOMAIN")
    if len(statuses) >= config.NXDOMAIN_FLOOR_SAMPLE and nxdomain == 0:
        logger.warning(
            "resolver sanity: 0 NXDOMAIN across %d resolved names. Expected ~2%%. "
            "A resolver that synthesises answers for nonexistent names would look "
            "exactly like this, and every dark-lane finding in this run depends on "
            "NXDOMAIN being reported honestly. Check DNS_NAMESERVERS (%s).",
            len(statuses), config.DNS_NAMESERVERS or "system /etc/resolv.conf")
    return {"resolved": len(statuses), "nxdomain": nxdomain}
