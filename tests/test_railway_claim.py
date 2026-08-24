"""acquire.py's Railway tenant-slot lane (T41): claim the slot, prove you
got it, proxy to the sinkhole. Design: ACQUIRE.md "Tenant slots".

Every test injects a FakeRailwayClient and a FakeLiveClient instead of a
real RailwayClient/httpx.Client, so nothing here ever reaches the network;
RailwayClient's own JSON-parsing correctness is covered separately in
test_railway_client.py against recorded fixtures.
"""
import json

import pytest

import acquire


def _write_approvals(tmp_path, rows):
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps(rows))
    return str(path)


class FakeRegistrar:
    """No domain rows in these tests - present only so acquire.main never
    has to build a real NamecheapClient."""

    def get_list(self):
        return set()


class FakeRailwayClient:
    """slot -> deterministic service id "svc_<slot>", so tests can key
    `domain_by_service` without depending on call order. `errors` maps a
    method name to an exception raised by that call."""

    def __init__(self, domain_by_service=None, errors=None):
        self.domain_by_service = domain_by_service or {}
        self.errors = errors or {}
        self.created = []
        self.deployed = []
        self.deleted = []

    def create_service(self, name):
        if "create_service" in self.errors:
            raise self.errors["create_service"]
        self.created.append(name)
        return {"id": f"svc_{name}", "name": name}

    def create_domain(self, service_id):
        if "create_domain" in self.errors:
            raise self.errors["create_domain"]
        return self.domain_by_service.get(service_id)

    def deploy_placeholder(self, service_id, nginx_conf):
        if "deploy_placeholder" in self.errors:
            raise self.errors["deploy_placeholder"]
        self.deployed.append((service_id, nginx_conf))

    def delete_service(self, service_id):
        self.deleted.append(service_id)


class FakeLiveClient:
    """hostname -> whatever status_code confirms (or fails to confirm) the
    sinkhole proxy. A hostname absent from `ok_hosts` reads as a 404."""

    def __init__(self, ok_hosts=()):
        self.ok_hosts = set(ok_hosts)
        self.requested = []

    def get(self, url):
        self.requested.append(url)
        host = url.split("://", 1)[1].split("/", 1)[0]
        return type("R", (), {"status_code": 200 if host in self.ok_hosts else 404})()


def _run(tmp_path, monkeypatch, approvals_rows, railway_client, live_client,
         time_fn=None, sleep_fn=None):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, approvals_rows)
    out_path = acquire.main(approvals, dry_run=False, registrar_client=FakeRegistrar(),
                            railway_client=railway_client, live_client=live_client,
                            platform_time_fn=time_fn, platform_sleep_fn=sleep_fn)
    return json.load(open(out_path))["rows"]


# ---- claim procedure ---------------------------------------------------

def test_a_different_domain_deletes_the_service_and_logs_claim_failed(tmp_path, monkeypatch):
    """Railway's generated domain is not guaranteed to match the requested
    service name - a create can succeed while capturing nothing."""
    railway = FakeRailwayClient(domain_by_service={"svc_foo-bar": "foo-bar-2.up.railway.app"})
    live = FakeLiveClient()
    rows = _run(tmp_path, monkeypatch, [{"platform": "railway", "slot": "foo-bar"}],
               railway, live)
    assert rows[0]["status"] == "CLAIM_FAILED"
    assert railway.deleted == ["svc_foo-bar"]
    assert railway.deployed == []         # never got as far as deploying
    assert live.requested == []           # or checking liveness


def test_exact_match_then_successful_live_check_logs_claimed(tmp_path, monkeypatch):
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_URL", "https://sink.example")
    railway = FakeRailwayClient(domain_by_service={"svc_foo-bar": "foo-bar.up.railway.app"})
    live = FakeLiveClient(ok_hosts={"foo-bar.up.railway.app"})
    rows = _run(tmp_path, monkeypatch, [{"platform": "railway", "slot": "foo-bar"}],
               railway, live)
    assert rows[0]["status"] == "CLAIMED"
    assert rows[0]["hostname"] == "foo-bar.up.railway.app"
    assert railway.deleted == []
    assert live.requested == ["https://foo-bar.up.railway.app/"]


def test_successful_create_but_failed_live_check_still_deletes_and_fails(tmp_path, monkeypatch):
    railway = FakeRailwayClient(domain_by_service={"svc_foo-bar": "foo-bar.up.railway.app"})
    live = FakeLiveClient(ok_hosts=())  # nothing confirms
    rows = _run(tmp_path, monkeypatch, [{"platform": "railway", "slot": "foo-bar"}],
               railway, live)
    assert rows[0]["status"] == "CLAIM_FAILED"
    assert railway.deleted == ["svc_foo-bar"]
    assert railway.deployed, "the placeholder was deployed before the live check ran"


# ---- custom domains: documented dead end -------------------------------

def test_railway_custom_domain_row_logs_mechanism_unsupported_no_claim_attempted(
        tmp_path, monkeypatch):
    """claim_custom_domain: false in platforms.json - Railway demands a TXT
    record before routing, so this mechanism is never attempted."""
    railway = FakeRailwayClient(domain_by_service={"svc_foo-bar": "foo-bar.up.railway.app"})
    live = FakeLiveClient(ok_hosts={"foo-bar.up.railway.app"})
    rows = _run(tmp_path, monkeypatch,
               [{"platform": "railway", "slot": "foo-bar",
                 "custom_domain": "dangling.example.com"}],
               railway, live)
    assert rows[0]["status"] == "MECHANISM_UNSUPPORTED"
    assert railway.created == []
    assert live.requested == []


# ---- the placeholder ----------------------------------------------------

def test_the_generated_nginx_config_proxies_to_the_sinkhole_and_sets_original_host(
        tmp_path, monkeypatch):
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_URL", "https://sink.example")
    railway = FakeRailwayClient(domain_by_service={"svc_foo-bar": "foo-bar.up.railway.app"})
    live = FakeLiveClient(ok_hosts={"foo-bar.up.railway.app"})
    _run(tmp_path, monkeypatch, [{"platform": "railway", "slot": "foo-bar"}], railway, live)
    _, nginx_conf = railway.deployed[0]
    assert "proxy_pass https://sink.example/railway/foo-bar/;" in nginx_conf
    assert "proxy_set_header X-Original-Host $host;" in nginx_conf


# ---- rate limiting, independent of Vercel's bucket -----------------------

def test_the_rate_limiter_paces_successive_creates_on_an_injected_clock(tmp_path, monkeypatch):
    monkeypatch.setattr(acquire, "ACQUIRE_PLATFORM_CLAIM_RATE", 2.0)  # min interval 0.5s
    railway = FakeRailwayClient(domain_by_service={
        f"svc_{s}": f"{s}.up.railway.app" for s in ("one", "two", "three")})
    live = FakeLiveClient(ok_hosts={"one.up.railway.app", "two.up.railway.app",
                                    "three.up.railway.app"})
    clock = {"t": 0.0}
    slept = []

    def fake_time():
        return clock["t"]

    async def fake_sleep(seconds):
        slept.append(seconds)
        clock["t"] += seconds

    rows = _run(tmp_path, monkeypatch,
               [{"platform": "railway", "slot": s} for s in ("one", "two", "three")],
               railway, live, time_fn=fake_time, sleep_fn=fake_sleep)
    assert [r["status"] for r in rows] == ["CLAIMED", "CLAIMED", "CLAIMED"]
    assert len(slept) == 2  # first create is free, the next two wait
    assert all(s == pytest.approx(0.5) for s in slept)


# ---- dry run ---------------------------------------------------------------

def test_dry_run_creates_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"platform": "railway", "slot": "foo-bar"}])
    railway = FakeRailwayClient(domain_by_service={"svc_foo-bar": "foo-bar.up.railway.app"})
    live = FakeLiveClient(ok_hosts={"foo-bar.up.railway.app"})
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar(),
                            railway_client=railway, live_client=live)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "DRY_RUN"
    assert railway.created == []
    assert live.requested == []


def test_dry_run_never_even_builds_a_default_railway_client(tmp_path, monkeypatch):
    """No RAILWAY_TOKEN, no injected client, --dry-run: main() must not try
    to construct a real RailwayClient/httpx.Client at all."""
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"platform": "railway", "slot": "foo-bar"}])
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "DRY_RUN"


def test_dry_run_never_attempts_a_custom_domain_row_either(tmp_path, monkeypatch):
    """MECHANISM_UNSUPPORTED is documented as never attempted, dry-run or
    not - it takes priority over the DRY_RUN fallback."""
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [
        {"platform": "railway", "slot": "foo-bar", "custom_domain": "dangling.example.com"}])
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "MECHANISM_UNSUPPORTED"
