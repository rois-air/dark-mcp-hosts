"""Networking helpers shared by every stage: retry/backoff and a throttle."""
import asyncio
import random
import time

from . import config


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
