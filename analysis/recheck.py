"""R10: the one place this whole console may touch the network.

A reviewer looking at a fingerprint verdict sometimes needs to know whether
the page still says what the capture says. The permitted footprint is
EXACTLY one HTTP GET, triggered explicitly by the reviewer, for one host,
one request at a time, rate-limited, carrying the identifying User-Agent
from `darkhosts.config.user_agent_for`. It fetches; it never claims - there
is no batch form of this control, no re-check-all, and rendering a page
must never itself issue one (server.py only calls `recheck_host` from the
POST handler, never from a GET).

Two throttles, both synchronous (this console has no event loop): a
per-host minimum gap (`darkhosts.config.PER_HOST_DELAY`, the same constant
the probe pipeline itself honours) and a global minimum gap derived from
`darkhosts.config.HTTP_RATE_LIMIT`, so a reviewer clicking rapidly across
many different hosts still can't concentrate load. `time_fn`/`sleep_fn` are
injectable so a test can prove a wait happened without sleeping on real
time.

stdlib + httpx (already a project dependency, used nowhere else in
analysis/) - no new dependency.
"""
import threading
import time

import httpx

from darkhosts import config


class RecheckError(Exception):
    """Raised before any request is issued (no configured contact) or
    wraps a transport failure. Either way: no retry. One activation is one
    request, successful or not."""


class HostRecheckThrottle:
    """One outstanding request per host, `config.PER_HOST_DELAY` apart, plus
    a global gap derived from `config.HTTP_RATE_LIMIT` covering every host -
    same shape as `darkhosts.util_net.TokenBucket`, but keyed per host and
    blocking rather than `async with`."""

    def __init__(self, *, per_host_delay=None, global_rate=None, time_fn=None, sleep_fn=None):
        self._per_host_delay = config.PER_HOST_DELAY if per_host_delay is None else per_host_delay
        rate = config.HTTP_RATE_LIMIT if global_rate is None else global_rate
        self._global_interval = 1.0 / rate
        self._time_fn = time_fn or time.monotonic
        self._sleep_fn = sleep_fn or time.sleep
        self._lock = threading.Lock()
        self._last_by_host = {}
        self._last_any = None

    def _wait_since(self, last, min_interval, now):
        if last is None:
            return now
        wait = last + min_interval - now
        if wait > 0:
            self._sleep_fn(wait)
            return self._time_fn()
        return now

    def wait_for(self, host):
        """Blocks (via the injected sleep_fn) until both the per-host and
        the global gap have elapsed, then records this activation as the
        new `last` for both. One call == one activation; there is no way
        to reserve a slot without also consuming it."""
        with self._lock:
            now = self._time_fn()
            now = self._wait_since(self._last_by_host.get(host), self._per_host_delay, now)
            now = self._wait_since(self._last_any, self._global_interval, now)
            self._last_by_host[host] = now
            self._last_any = now


def recheck_host(host, contact, *, path="/", throttle, transport=None, client_cls=httpx.Client):
    """Issue exactly one GET to `https://{host}{path}`.

    `throttle` is mandatory (never a module-level default) so nothing here
    can share state across a test's server instances by accident; the real
    server keeps exactly one `HostRecheckThrottle` for its whole life.
    `transport` is httpx's own test seam (`httpx.MockTransport`) - never a
    bespoke client swap - and is passed through only when given, so a real
    run still uses httpx's real transport.

    Returns {"host", "url", "status_code"}. Raises `RecheckError` - never
    retried - if no contact is configured or the request itself fails.
    """
    try:
        user_agent = config.user_agent_for(contact)
    except ValueError as exc:
        raise RecheckError(str(exc)) from exc

    throttle.wait_for(host)

    url = f"https://{host}{path}"
    client_kwargs = {"timeout": config.HTTP_TIMEOUT, "headers": {"User-Agent": user_agent}}
    if transport is not None:
        client_kwargs["transport"] = transport
    try:
        with client_cls(**client_kwargs) as client:
            response = client.get(url)
    except httpx.HTTPError as exc:
        raise RecheckError(f"{type(exc).__name__}: {exc}") from exc
    return {"host": host, "url": url, "status_code": response.status_code}
