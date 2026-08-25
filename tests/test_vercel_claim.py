"""acquire.py's Vercel tenant-slot lane (T40): claim the slot, prove you got
it, proxy to the sinkhole. Design: ACQUIRE.md "Tenant slots".

Every test injects a FakeVercelClient and a FakeLiveClient instead of a real
VercelClient/httpx.Client, so nothing here ever reaches the network;
VercelClient's own JSON-parsing correctness is covered separately in
test_vercel_client.py against recorded fixtures.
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


class FakeVercelClient:
    """slot -> deterministic project id "prj_<slot>", so tests can key
    `domains_by_project` without depending on call order. `errors` maps a
    method name to an exception raised by that call."""

    def __init__(self, domains_by_project=None, errors=None):
        self.domains_by_project = domains_by_project or {}
        self.errors = errors or {}
        self.created = []
        self.attached = []
        self.deployed = []

    def create_project(self, name):
        if "create_project" in self.errors:
            raise self.errors["create_project"]
        self.created.append(name)
        return {"id": f"prj_{name}", "name": name}

    def list_domains(self, project_id):
        if "list_domains" in self.errors:
            raise self.errors["list_domains"]
        return self.domains_by_project.get(project_id, [])

    def attach_domain(self, project_id, domain):
        if "attach_domain" in self.errors:
            raise self.errors["attach_domain"]
        self.attached.append((project_id, domain))

    def deploy_placeholder(self, project_id, name, vercel_json):
        if "deploy_placeholder" in self.errors:
            raise self.errors["deploy_placeholder"]
        self.deployed.append((project_id, name, vercel_json))


class FakeLiveClient:
    """hostname -> whether OUR placeholder answers it. Confirmation is the
    HOLD_HEADER, never the status code: the no-sinkhole placeholder returns
    404 on purpose, and so does an unclaimed slot.

    `slots` maps hostname -> slot value echoed in the header; a hostname
    absent from it answers with no header at all."""

    def __init__(self, slots=None):
        self.slots = dict(slots or {})
        self.requested = []

    def get(self, url):
        self.requested.append(url)
        host = url.split("://", 1)[1].split("/", 1)[0]
        headers = ({acquire.HOLD_HEADER: self.slots[host]} if host in self.slots else {})
        return type("R", (), {"status_code": 404, "headers": headers})()


def _run(tmp_path, monkeypatch, approvals_rows, vercel_client, live_client,
         time_fn=None, sleep_fn=None):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, approvals_rows)
    out_path = acquire.main(approvals, dry_run=False, registrar_client=FakeRegistrar(),
                            vercel_client=vercel_client, live_client=live_client,
                            platform_time_fn=time_fn, platform_sleep_fn=sleep_fn)
    return json.load(open(out_path))["rows"]


# ---- claim procedure ---------------------------------------------------

def test_a_different_alias_logs_claim_failed_and_retains_the_project(tmp_path, monkeypatch):
    """Vercel's create can succeed while capturing nothing - a project named
    <label> may be handed <label>-<yourteam>.vercel.app instead. That is the
    ONLY meaning of CLAIM_FAILED: we did not capture the target hostname.

    The project is still not deleted. Nothing in this module can release a
    resource, so an unwanted one is surfaced by id for a human instead."""
    vercel = FakeVercelClient(domains_by_project={"prj_foo-bar": ["foo-bar-otherteam.vercel.app"]})
    live = FakeLiveClient()
    rows = _run(tmp_path, monkeypatch, [{"platform": "vercel", "slot": "foo-bar"}], vercel, live)
    assert rows[0]["status"] == "CLAIM_FAILED"
    assert rows[0]["orphan_project_id"] == "prj_foo-bar"
    assert rows[0]["orphan_needs_manual_cleanup"] is True
    assert vercel.deployed == []          # never got as far as deploying
    assert live.requested == []           # or checking liveness


def test_exact_match_then_successful_live_check_logs_claimed(tmp_path, monkeypatch):
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_URL", "https://sink.example")
    vercel = FakeVercelClient(domains_by_project={"prj_foo-bar": ["foo-bar.vercel.app"]})
    live = FakeLiveClient(slots={"foo-bar.vercel.app": "foo-bar"})
    rows = _run(tmp_path, monkeypatch, [{"platform": "vercel", "slot": "foo-bar"}], vercel, live)
    assert rows[0]["status"] == "CLAIMED"
    assert rows[0]["hostname"] == "foo-bar.vercel.app"
    assert live.requested == ["https://foo-bar.vercel.app/"]


def test_captured_but_unconfirmed_keeps_the_hold_as_claimed_unverified(tmp_path, monkeypatch):
    """The exact match passed, so THE SLOT IS OURS. An unconfirmed live check
    after that point is a reporting problem, never a reason to release it -
    deleting here would hand the slot straight back to whoever was going to
    take it. Expected state until the sinkhole is deployed."""
    vercel = FakeVercelClient(domains_by_project={"prj_foo-bar": ["foo-bar.vercel.app"]})
    live = FakeLiveClient()  # nothing confirms
    rows = _run(tmp_path, monkeypatch, [{"platform": "vercel", "slot": "foo-bar"}], vercel, live)
    assert rows[0]["status"] == "CLAIMED_UNVERIFIED"
    assert rows[0]["project_id"] == "prj_foo-bar"
    assert rows[0]["hostname"] == "foo-bar.vercel.app"
    assert "orphan_project_id" not in rows[0]
    assert vercel.deployed, "the placeholder was deployed before the live check ran"


def test_a_failed_placeholder_deploy_also_keeps_the_hold(tmp_path, monkeypatch):
    vercel = FakeVercelClient(
        domains_by_project={"prj_foo-bar": ["foo-bar.vercel.app"]},
        errors={"deploy_placeholder": RuntimeError("deploy blew up")})
    live = FakeLiveClient()
    rows = _run(tmp_path, monkeypatch, [{"platform": "vercel", "slot": "foo-bar"}], vercel, live)
    assert rows[0]["status"] == "CLAIMED_UNVERIFIED"
    assert rows[0]["project_id"] == "prj_foo-bar"
    assert live.requested == []


def test_custom_domain_claim_attaches_instead_of_checking_domains(tmp_path, monkeypatch):
    """claim_custom_domain: true (ACQUIRE.md) - same code path, but the
    hostname is the approved dangling custom domain, not <slot>.vercel.app,
    and there's no alias ambiguity to check."""
    vercel = FakeVercelClient()
    live = FakeLiveClient(slots={"dangling.example.com": "foo-bar"})
    rows = _run(tmp_path, monkeypatch,
               [{"platform": "vercel", "slot": "foo-bar", "custom_domain": "dangling.example.com"}],
               vercel, live)
    assert rows[0]["status"] == "CLAIMED"
    assert rows[0]["hostname"] == "dangling.example.com"
    assert vercel.attached == [("prj_foo-bar", "dangling.example.com")]
    assert live.requested == ["https://dangling.example.com/"]


# ---- the placeholder ----------------------------------------------------

def test_with_no_sinkhole_the_placeholder_serves_404_for_every_path(tmp_path, monkeypatch):
    """The sinkhole is not deployed yet. Hold the slot anyway and fail stale
    clients closed - a 404 for everything - while still marking the response
    as ours so the live check can recognise it."""
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_URL", None)
    vercel = FakeVercelClient(domains_by_project={"prj_foo-bar": ["foo-bar.vercel.app"]})
    live = FakeLiveClient(slots={"foo-bar.vercel.app": "foo-bar"})
    rows = _run(tmp_path, monkeypatch, [{"platform": "vercel", "slot": "foo-bar"}], vercel, live)
    assert rows[0]["status"] == "CLAIMED"
    _, _, vercel_json = vercel.deployed[0]
    assert vercel_json == {"routes": [{"src": "/(.*)", "status": 404,
                                       "headers": {acquire.HOLD_HEADER: "foo-bar"}}]}
    assert "rewrites" not in vercel_json


def test_once_the_sinkhole_url_is_set_the_placeholder_rewrites_to_it(tmp_path, monkeypatch):
    """Switching the placeholder from 404 to proxy is config plus a redeploy,
    never a code change."""
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_URL", "https://sink.example")
    vercel = FakeVercelClient(domains_by_project={"prj_foo-bar": ["foo-bar.vercel.app"]})
    live = FakeLiveClient(slots={"foo-bar.vercel.app": "foo-bar"})
    _run(tmp_path, monkeypatch, [{"platform": "vercel", "slot": "foo-bar"}], vercel, live)
    _, _, vercel_json = vercel.deployed[0]
    assert vercel_json["rewrites"] == [
        {"source": "/(.*)", "destination": "https://sink.example/vercel/foo-bar/$1"}]
    assert vercel_json["headers"][0]["headers"] == [
        {"key": acquire.HOLD_HEADER, "value": "foo-bar"}]


# ---- rate limiting --------------------------------------------------------

def test_the_rate_limiter_paces_successive_creates_on_an_injected_clock(tmp_path, monkeypatch):
    monkeypatch.setattr(acquire, "ACQUIRE_PLATFORM_CLAIM_RATE", 2.0)  # min interval 0.5s
    vercel = FakeVercelClient(domains_by_project={
        f"prj_{s}": [f"{s}.vercel.app"] for s in ("one", "two", "three")})
    live = FakeLiveClient(slots={f"{s}.vercel.app": s for s in ("one", "two", "three")})
    clock = {"t": 0.0}
    slept = []

    def fake_time():
        return clock["t"]

    async def fake_sleep(seconds):
        slept.append(seconds)
        clock["t"] += seconds

    rows = _run(tmp_path, monkeypatch,
               [{"platform": "vercel", "slot": s} for s in ("one", "two", "three")],
               vercel, live, time_fn=fake_time, sleep_fn=fake_sleep)
    assert [r["status"] for r in rows] == ["CLAIMED", "CLAIMED", "CLAIMED"]
    assert len(slept) == 2  # first create is free, the next two wait
    assert all(s == pytest.approx(0.5) for s in slept)


# ---- dry run ---------------------------------------------------------------

def test_dry_run_creates_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"platform": "vercel", "slot": "foo-bar"}])
    vercel = FakeVercelClient(domains_by_project={"prj_foo-bar": ["foo-bar.vercel.app"]})
    live = FakeLiveClient(slots={"foo-bar.vercel.app": "foo-bar"})
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar(),
                            vercel_client=vercel, live_client=live)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "DRY_RUN"
    assert vercel.created == []
    assert live.requested == []


def test_dry_run_never_even_builds_a_default_vercel_client(tmp_path, monkeypatch):
    """No VERCEL_TOKEN, no injected client, --dry-run: main() must not try
    to construct a real VercelClient/httpx.Client at all."""
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"platform": "vercel", "slot": "foo-bar"}])
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "DRY_RUN"
