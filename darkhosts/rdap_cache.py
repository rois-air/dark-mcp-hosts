"""Persistent RDAP answers, keyed by registrable domain.

Two reasons this is not optional once stage 4 de-gates:

  1. 40,117 names collapse to 21,933 registrable domains (1.83 names each), so
     the cache halves the request count before any TTL benefit.
  2. A daily re-run would otherwise re-ask 22k registries the same question
     every night. Registries are third parties; not asking is the politest
     rate limit there is.

TTL is by status, not uniform, because the statuses mean different things:
UNREGISTERED is the finding itself and is re-confirmed every run; INCONCLUSIVE
is a failure to answer and should be retried soon; REGISTERED is stable, but
NOT permanent - a lapse is exactly what we are watching for, so it expires in
a week rather than never.

Callers that already know a name is DNS-dark should pass max_age_days=0. That
population is ~2% of names and is the actionable one; staleness there costs
more than the request saves.

ponytail: one json file, rewritten whole on save. 22k entries is ~2 MB. Move
to sqlite if it ever stops fitting in memory comfortably.
"""
import asyncio
import datetime
import json
import os

from .util_io import write_stage

TTL_DAYS = {"UNREGISTERED": 1, "INCONCLUSIVE": 1, "REGISTERED": 7}


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


class RdapCache:
    def __init__(self, path=None):
        self.path = path or os.environ.get("DARKHOSTS_RDAP_CACHE") or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "rdap_cache.json")
        self.entries = {}
        # Domains asked during THIS process. max_age_days=0 means "do not trust
        # a previous run's answer" - it does NOT mean "ask the same registry the
        # same question once per dark host". 125 dark names share wishpool.app,
        # and a TTL of zero seconds turns that into 125 identical requests to
        # one endpoint, which the throttle paces but never deduplicates.
        self.fresh = set()
        # domain -> rdap.parse_domain() output for lookups made in THIS process.
        # Deliberately not persisted: rdap_cache.json's {status, checked_at}
        # schema is read elsewhere, and a stale lifecycle is worse than none (a
        # domain sits in redemption for ~30 days, then the answer inverts). In
        # memory it still does the job it has to do - those same 125 dark names
        # sharing one registrable domain all report the same lifecycle, instead
        # of the first name getting it and the other 124 getting nothing.
        self.details = {}
        self.hits = 0
        self.misses = 0
        # domain -> asyncio.Lock, created lazily. get()/put() are a
        # check-then-act pair straddling a network round-trip, so two
        # coroutines asking about the same domain concurrently can both see a
        # cache miss and both go to the registry. Serialising onto a
        # per-domain lock fixes that without touching unrelated domains -
        # dict access here has no await point, so no race can create two
        # locks for one domain.
        self._locks = {}
        if os.path.exists(self.path):
            try:
                self.entries = json.load(open(self.path))
            except Exception:
                # A corrupt cache is a performance problem, never a correctness
                # one - drop it and re-ask rather than failing the run.
                self.entries = {}

    def get(self, domain, max_age_days=None):
        """A fresh cached status, or None to go ask."""
        e = self.entries.get(domain)
        if not e:
            self.misses += 1
            return None
        if domain in self.fresh:
            self.hits += 1
            return e["status"]
        ttl = TTL_DAYS.get(e["status"], 1) if max_age_days is None else max_age_days
        age = (_now() - datetime.datetime.fromisoformat(e["checked_at"])).total_seconds()
        if age > ttl * 86400:
            self.misses += 1
            return None
        self.hits += 1
        return e["status"]

    def put(self, domain, status, details=None):
        self.entries[domain] = {"status": status, "checked_at": _now().isoformat()}
        if details:
            self.details[domain] = details

    def details_for(self, domain):
        """Parsed RDAP detail for a domain asked during this process; {} if the
        answer came from an earlier run (which stored the status only).
        """
        return self.details.get(domain, {})

    def mark_asked(self, domain):
        """Record that a registry answered for `domain` during THIS process.

        Set at the point of asking, not on every write, so seeding an entry
        (a test fixture, a migration) still reads as a previous run's answer.
        """
        self.fresh.add(domain)

    def lock_for(self, domain):
        """An asyncio.Lock scoped to `domain`, reused for the life of this
        cache instance. A second lookup() for the same domain awaits this
        instead of racing to the registry; a lookup() for a different domain
        gets its own lock and is never held up by this one. Released
        automatically (via `async with`) even if the caller raises, so a
        failed lookup never leaves the domain permanently blocked.
        """
        lock = self._locks.get(domain)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[domain] = lock
        return lock

    def checked_at(self, domain):
        e = self.entries.get(domain)
        return e["checked_at"] if e else None

    def save(self):
        write_stage(self.path, self.entries)
