"""The de-gated platform lane, the per-endpoint throttle, and the RDAP cache.

Offline: client, resolver, bootstrap and clock are all injected.

The rule under test that matters most: on a name that STILL RESOLVES, a CNAME
matching a platform pattern proves nothing, because a claimed app and an
abandoned one carry the same CNAME. Only the platform's own not-found body
distinguishes them. Getting this wrong marks all 243 body-lane names
takeoverable on the first run, and every one of them reads as a real finding.
"""
import asyncio
import json

import pytest

from darkhosts import config, rdap
from darkhosts.rdap_cache import RdapCache
from darkhosts.stages import s4_takeover
from darkhosts.util_io import append_jsonl, read_stage, write_stage
from darkhosts.util_net import RegistryThrottle

CONTACT = "you@example.org"
BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}

# platforms.json's real Vercel entry: CNAME *.vercel.app, confirmation body.
VERCEL_UNCLAIMED = b"The deployment could not be found on Vercel"
VERCEL_CLAIMED = b"<html>a perfectly normal running app</html>"


class FakeResponse:
    def __init__(self, status_code, content=b""):
        self.status_code = status_code
        self.content = content


class FakeClient:
    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        if url not in self._plan:
            raise AssertionError(f"unplanned request to {url}")
        return self._plan[url]


def _live_cname(host, target):
    """A name that resolves fine, via a CNAME to a platform."""
    return {"status": "OK", "a": ["203.0.113.10"], "aaaa": [],
            "cname_chain": [target]}


def _setup(tmp_path, host, dns, seed_targets=None):
    state = [{"target_id": f"{host}:443", "host": host, "port": 443,
              "resolution_status": "ALIVE", "evidence": {"reason": "test"}}]
    write_stage(str(tmp_path / "03_state.json"), state)
    append_jsonl(str(tmp_path / "02_captures.jsonl"), {
        "target_id": f"{host}:443", "ip": "203.0.113.10", "port": 443,
        "host": host, "path": None, "method": None, "layer_reached": "dns",
        "dns": dns, "http_status": None, "headers": {}, "body_snippet": "",
        "tier": None, "error": None, "observed_at": "2026-01-01T00:00:00+00:00"})
    if seed_targets is not None:
        write_stage(str(tmp_path / "01_seed.json"), seed_targets)
    return tmp_path


def _run(tmp_path, client, **kw):
    out = tmp_path / "04_verdicts.json"
    seed = tmp_path / "01_seed.json"
    s4_takeover.run(
        input_path=str(tmp_path / "03_state.json"),
        captures_path=str(tmp_path / "02_captures.jsonl"),
        output_path=str(out), seed_path=str(seed) if seed.exists() else "",
        contact=CONTACT, client=client, rdap_bootstrap=BOOTSTRAP, **kw)
    return read_stage(str(out))


def test_a_live_platform_name_is_surfaced_for_review_not_asserted(tmp_path):
    """These two tests used to assert the opposite, and passed, because the
    fixture picked a PER-TENANT cname (`ghost.vercel.app`) - the one shape where
    fetching the CNAME target is meaningful. Real Vercel custom domains almost
    all point at the SHARED `cname.vercel-dns.com`, where the same fetch returns
    "deployment could not be found" for claimed and abandoned names alike. The
    invented data was right for a reason nobody stated, and production was the
    other shape 128 times over.

    A resolving name now yields a review candidate and no claim.
    """
    _setup(tmp_path, "app.example.com",
           _live_cname("app.example.com", "cname.vercel-dns.com"))
    client = FakeClient({})   # unplanned GETs raise, which is the assertion
    rows = _run(tmp_path, client, degate=True)

    assert len(rows) == 1
    assert rows[0]["verdict"] == {
        "takeoverable": False, "method": "PROVIDER_FINGERPRINT",
        "platform": "Vercel", "confidence": "low", "review": True}
    # RDAP must NOT have been asked: the name resolves, so its apex is
    # registered by construction and a lookup is a wasted third-party request.
    assert rows[0]["rdap_status"] == rdap.NOT_APPLICABLE
    assert rows[0]["resolution_status"] == "RESOLVES"
    # And no body request either: it could only ever have said one thing.
    assert client.calls == []


def test_the_body_lane_still_confirms_a_DARK_name(tmp_path):
    """The lane is not dead - on a dangling CNAME the target genuinely is the
    unclaimed slot, so the fingerprint means what it says. Only the resolving
    lane lost its claim."""
    dns = {"status": "NXDOMAIN", "a": [], "aaaa": [],
           "cname_chain": ["ghost.vercel.app"]}
    _setup(tmp_path, "app.example.com", dns)
    client = FakeClient({"https://ghost.vercel.app/": FakeResponse(404, VERCEL_UNCLAIMED)})
    rows = _run(tmp_path, client, degate=True)

    assert rows[0]["verdict"]["takeoverable"] is True
    assert rows[0]["verdict"]["confidence"] == "high"
    # RDAP first (the name is dark, so its registration is a live question),
    # then the one body confirmation.
    assert client.calls == ["https://rdap.example-registry.com/domain/example.com",
                            "https://ghost.vercel.app/"]


def test_degate_off_leaves_the_live_name_alone(tmp_path):
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", "ghost.vercel.app"))
    client = FakeClient({})
    assert _run(tmp_path, client, degate=False) == []
    assert client.calls == []


def test_checked_at_and_provenance_are_recorded(tmp_path):
    _setup(tmp_path, "app.example.com", _live_cname("app.example.com", "ghost.vercel.app"),
           seed_targets=[{"target_id": "app.example.com:443",
                          "authority": "app.example.com", "port": 443, "kind": "name",
                          "sources": [{"source": "registry:official"}]}])
    client = FakeClient({"https://ghost.vercel.app/": FakeResponse(404, VERCEL_UNCLAIMED)})
    rows = _run(tmp_path, client, degate=True)
    assert rows[0]["provenance"] == "PUBLISHED_LISTING"
    # A snapshot date cannot answer "when was THIS name last checked".
    assert rows[0]["checked_at"].startswith("20")


@pytest.mark.parametrize("sources,kind,expected", [
    ([{"source": "registry:pulsemcp"}], "name", "PUBLISHED_LISTING"),
    ([{"source": "censys_web"}], "name", "CERT_OR_WEB_PROPERTY"),
    ([{"source": "shodan"}], "ip", "SCANNER_PTR_LABEL"),
    ([{"source": "shodan"}], "name", "UNKNOWN"),
])
def test_provenance_classes(tmp_path, sources, kind, expected):
    """coppertruth.net was high-confidence takeoverable from 08-10 and worthless:
    a Shodan PTR label on an IP whose real MCP service was a different name.
    UNKNOWN is deliberately a real answer rather than a guess."""
    seed = [{"target_id": "h.example:443", "authority": "h.example", "port": 443,
             "kind": kind, "sources": sources}]
    write_stage(str(tmp_path / "01_seed.json"), seed)
    assert s4_takeover._provenance(str(tmp_path / "01_seed.json")) == {"h.example": expected}


def test_ptr_label_alias_on_an_ip_target_is_scanner_attached(tmp_path):
    """The coppertruth.net shape exactly: an IP-keyed target carrying both the
    PTR label and the name actually serving, as aliases of each other."""
    seed = [{"target_id": "203.0.113.7:443", "authority": "203.0.113.7", "port": 443,
             "kind": "ip", "aliases": ["ptr-label.example", "real-service.example"],
             "sources": [{"source": "shodan"}]}]
    write_stage(str(tmp_path / "01_seed.json"), seed)
    prov = s4_takeover._provenance(str(tmp_path / "01_seed.json"))
    assert prov == {"ptr-label.example": "SCANNER_PTR_LABEL",
                    "real-service.example": "SCANNER_PTR_LABEL"}
    assert "203.0.113.7" not in prov  # an address is never a name


# ---- rate safety -------------------------------------------------------

def test_throttle_paces_each_endpoint_separately():
    """A global bucket cannot see concentration. .com is 39.9% of registrable
    domains and every one of those hits ONE Verisign endpoint; Vercel is 64% of
    the body lane. Polite in aggregate is still abusive to that host."""
    clock = [0.0]
    slept = []

    async def sleep_fn(d):
        slept.append(d)
        clock[0] += d

    t = RegistryThrottle(1000, 2, time_fn=lambda: clock[0], sleep_fn=sleep_fn)

    async def go():
        # Two hits on ONE endpoint must be paced apart...
        async with t.for_url("https://rdap.verisign.com/com/v1/domain/a.com"):
            pass
        async with t.for_url("https://rdap.verisign.com/com/v1/domain/b.com"):
            pass
        first = list(slept)
        # ...while a different endpoint is not held back by it.
        async with t.for_url("https://rdap.other.example/domain/c.io"):
            pass
        return first, list(slept)

    first, after = asyncio.run(go())
    # Same endpoint twice: paced by the per-endpoint cap, 2/s => 500ms.
    assert first and first[-1] == pytest.approx(0.5)
    # A different endpoint waits only the GLOBAL interval (1000/s => 1ms), not
    # the 500ms it would have inherited from a single shared bucket. Both caps
    # are live and they are independent - that is the whole point.
    assert after[len(first):] == [pytest.approx(0.001)]
    assert t.endpoints() == ["rdap.other.example", "rdap.verisign.com"]


# ---- cache -------------------------------------------------------------

def test_cache_serves_a_hit_without_a_request(tmp_path):
    cache = RdapCache(str(tmp_path / "c.json"))
    cache.put("example.com", rdap.REGISTERED)
    client = FakeClient({})  # any request raises
    got = asyncio.run(rdap.lookup("example.com", client, CONTACT,
                                  bootstrap=BOOTSTRAP, cache=cache))
    assert got == rdap.REGISTERED
    assert client.calls == []


def test_a_dark_name_is_never_answered_from_cache(tmp_path):
    """max_age_days=0. The dark set is ~2% of names and is the only actionable
    population; a stale REGISTERED there hides the finding we are hunting."""
    cache = RdapCache(str(tmp_path / "c.json"))
    cache.put("example.com", rdap.REGISTERED)
    client = FakeClient({"https://rdap.example-registry.com/domain/example.com":
                         FakeResponse(404)})
    got = asyncio.run(rdap.lookup("example.com", client, CONTACT,
                                  bootstrap=BOOTSTRAP, cache=cache, max_age_days=0))
    assert got == rdap.UNREGISTERED, "cache overrode a live re-check of a dark name"
    assert cache.get("example.com", 1) == rdap.UNREGISTERED  # and the flip is stored


def test_a_corrupt_cache_is_dropped_not_fatal(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{ not json")
    cache = RdapCache(str(p))
    assert cache.entries == {}


def test_bootstrap_failure_is_not_cached(tmp_path):
    """INCONCLUSIVE from a failed bootstrap fetch is a fact about our request,
    not about the domain - caching it would poison the name for a day."""
    cache = RdapCache(str(tmp_path / "c.json"))
    client = FakeClient({rdap.BOOTSTRAP_URL: FakeResponse(500)})
    got = asyncio.run(rdap.lookup("example.com", client, CONTACT, cache=cache))
    assert got == rdap.INCONCLUSIVE
    assert cache.entries == {}


def test_a_resolving_platform_name_is_never_claimed_takeoverable(monkeypatch):
    """The false-positive regression, in one assertion.

    128 live claimed sites were published as takeoverable at high confidence
    because _confirm_body fetched the CNAME TARGET (cname.vercel-dns.com),
    which answers "deployment could not be found" for everyone. Here the body
    lane is rigged to return that exact fingerprint - the worst case - and the
    verdict must still refuse to assert.
    """
    async def go():
        calls = []

        async def spy(client, host, contact, bucket, throttle=None):
            calls.append(host)
            return "The deployment could not be found on Vercel"

        monkeypatch.setattr(s4_takeover, "_confirm_body", spy)
        dns_live_on_vercel = {"status": "OK", "a": ["203.0.113.10"], "aaaa": [],
                              "cname_chain": ["cname.vercel-dns.com"]}
        verdict, rdap_status = await s4_takeover._build_verdict_for_host(
            "claimed.example", dns_live_on_vercel, None, None, CONTACT, None, {})
        assert verdict["takeoverable"] is False
        assert verdict["confidence"] == "low"
        assert verdict["review"] is True   # surfaced, not asserted
        assert rdap_status == rdap.NOT_APPLICABLE
        # And the request that could only ever say one thing is not made at all.
        assert calls == []

    asyncio.run(go())
