"""acquire.py: approvals contract, deterministic order, per-run log (T36),
the Namecheap domain lane - reconcile, quote, caps, purchase (T37), and the
sinkhole DNS write on purchase - apex plus every observed name under it (T38).

Every test injects a FakeRegistrar instead of a real NamecheapClient, so
nothing here ever reaches the network; NamecheapClient's own XML-parsing
correctness is covered separately in test_namecheap.py against recorded
fixtures.
"""
import datetime
import json
import os

import pytest

import acquire


def _write_approvals(tmp_path, rows):
    path = tmp_path / "approvals.json"
    path.write_text(json.dumps(rows))
    return str(path)


def _snapshot(root, name, targets, states):
    """A minimal census snapshot: a seed with `targets` and a state row per
    target - watch.watched_names() drops any name whose every state is
    NOT_MCP_UNVERIFIED, so a name that must be watched needs some other state.
    """
    d = os.path.join(root, name)
    os.makedirs(d)
    with open(os.path.join(d, "01_seed.json"), "w") as f:
        json.dump({"targets": targets}, f)
    with open(os.path.join(d, "03_state.json"), "w") as f:
        json.dump(states, f)


class FakeRegistrar:
    """held: domains getList already reports. quotes: domain -> quote dict,
    default {tld_supported: True, available: True, price: 10.0} for anything
    not listed. create_error, if set, is raised by every create() call.
    set_hosts_error, if set, is raised by every set_hosts() call.
    """

    def __init__(self, held=(), quotes=None, create_error=None, get_list_error=None,
                set_hosts_error=None):
        self.held = set(held)
        self.quotes = quotes or {}
        self.create_calls = []
        self.set_hosts_calls = []
        self.create_error = create_error
        self.get_list_error = get_list_error
        self.set_hosts_error = set_hosts_error

    def get_list(self):
        if self.get_list_error:
            raise self.get_list_error
        return self.held

    def quote(self, domain):
        return self.quotes.get(
            domain, {"tld_supported": True, "available": True, "price": 10.0})

    def create(self, domain, years, contact):
        self.create_calls.append((domain, years, contact))
        if self.create_error:
            raise self.create_error
        return {"charged_amount": self.quote(domain).get("price")}

    def set_hosts(self, domain, records):
        self.set_hosts_calls.append((domain, records))
        if self.set_hosts_error:
            raise self.set_hosts_error


def test_one_row_per_approval_each_status_from_the_vocabulary(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [
        {"domain": "b.example"},
        {"domain": "a.example"},
        {"platform": "vercel", "slot": "foo-bar"},
    ])
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    assert len(written["rows"]) == 3
    for row in written["rows"]:
        assert row["status"] in acquire.ALL_STATUSES


def test_rows_are_processed_in_deterministic_domain_slot_order(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [
        {"domain": "zebra.example"},
        {"platform": "railway", "slot": "abc"},
        {"domain": "apple.example"},
    ])
    out_path = acquire.main(approvals, dry_run=True, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    ordered = [acquire._sort_key(r) for r in written["rows"]]
    assert ordered == sorted(ordered)
    assert ordered[0] == "apple.example"


def test_dry_run_is_the_default_and_never_reaches_a_purchase_path(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    registrar = FakeRegistrar()
    out_path = acquire.main(approvals, registrar_client=registrar)  # no dry_run kwarg
    written = json.load(open(out_path))
    assert written["dry_run"] is True
    assert written["rows"][0]["status"] == "DRY_RUN"
    assert registrar.create_calls == []


def test_platform_row_still_has_no_client_and_cannot_claim(tmp_path, monkeypatch):
    """Neither Vercel (T40) nor Railway (T41) claims a Heroku slot - a Heroku
    row must still never come back CLAIMED, live flag or not. See
    tests/test_vercel_claim.py and tests/test_railway_claim.py for the
    platforms this lane does claim."""
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"platform": "heroku", "slot": "foo-bar"}])
    out_path = acquire.main(approvals, dry_run=False, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "PLATFORM_ERROR"


def test_two_runs_same_date_produce_two_files_second_time_suffixed(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "a.example"}])
    registrar = FakeRegistrar()
    first = acquire.main(approvals, dry_run=True, registrar_client=registrar)
    second = acquire.main(approvals, dry_run=True, registrar_client=registrar)
    assert first != second
    written = sorted((tmp_path / "acquire").glob("*.json"))
    assert len(written) == 2, [p.name for p in written]
    assert written[0].name.count("T") == 0 and "T" in written[1].name
    assert json.load(open(first))  # the first run's file was not overwritten


def test_approvals_may_be_a_bare_list_or_wrapped_in_a_dict(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    path = tmp_path / "wrapped.json"
    path.write_text(json.dumps({"approvals": [{"domain": "a.example"}]}))
    out_path = acquire.main(str(path), dry_run=True, registrar_client=FakeRegistrar())
    written = json.load(open(out_path))
    assert len(written["rows"]) == 1


def test_acquire_dir_is_gitignored():
    import pathlib
    import subprocess
    repo = pathlib.Path(__file__).resolve().parent.parent
    result = subprocess.run(
        ["git", "-C", str(repo), "check-ignore", "--no-index", "acquire/2026-01-01.json"],
        capture_output=True, text=True)
    assert result.returncode == 0, "acquire/ is not gitignored"


# --- T37: reconcile, quote, caps, purchase ----------------------------------

def test_already_held_domain_is_skipped_no_create_attempted(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "held.example"}])
    registrar = FakeRegistrar(held={"held.example"})
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "ALREADY_HELD"
    assert registrar.create_calls == []


def test_quote_above_domain_cap_logs_exceeded_domain_cap(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    monkeypatch.setattr(acquire, "ACQUIRE_MAX_PRICE_PER_DOMAIN", 20.0)
    approvals = _write_approvals(tmp_path, [{"domain": "pricey.example"}])
    registrar = FakeRegistrar(quotes={
        "pricey.example": {"tld_supported": True, "available": True, "price": 999.0}})
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "EXCEEDED_DOMAIN_CAP"
    assert registrar.create_calls == []


def test_run_cap_binds_mid_list_later_rows_still_evaluated(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    monkeypatch.setattr(acquire, "ACQUIRE_MAX_PRICE_PER_DOMAIN", 100.0)
    monkeypatch.setattr(acquire, "ACQUIRE_MAX_SPEND_PER_RUN", 15.0)
    # Alphabetical processing order: a < b < c.
    approvals = _write_approvals(tmp_path, [
        {"domain": "a.example"},
        {"domain": "b.example"},
        {"domain": "c.example"},
    ])
    registrar = FakeRegistrar(quotes={
        "a.example": {"tld_supported": True, "available": True, "price": 10.0},
        "b.example": {"tld_supported": True, "available": True, "price": 10.0},
        "c.example": {"tld_supported": True, "available": True, "price": 5.0},
    })
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    by_domain = {r["domain"]: r["status"] for r in json.load(open(out_path))["rows"]}
    assert by_domain["a.example"] == "PURCHASED"        # spends 10, total now 10
    assert by_domain["b.example"] == "EXCEEDED_RUN_CAP"  # 10+10=20 > 15 cap
    assert by_domain["c.example"] == "PURCHASED"        # 10+5=15 <= 15 cap - still evaluated
    assert {c[0] for c in registrar.create_calls} == {"a.example", "c.example"}


def test_unsupported_tld_logs_tld_unsupported(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.invalidtld"}])
    registrar = FakeRegistrar(quotes={
        "gone.invalidtld": {"tld_supported": False, "available": False, "price": None}})
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "TLD_UNSUPPORTED"
    assert registrar.create_calls == []


def test_dry_run_quotes_for_real_but_never_creates(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    registrar = FakeRegistrar(quotes={
        "gone.example": {"tld_supported": True, "available": True, "price": 12.98}})
    out_path = acquire.main(approvals, dry_run=True, registrar_client=registrar)
    written = json.load(open(out_path))
    row = written["rows"][0]
    assert row["status"] == "DRY_RUN"
    assert row["price"] == 12.98  # the quote still ran
    assert registrar.create_calls == []


def test_successful_purchase_logs_price_expires_at_privacy_and_autorenew(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    registrar = FakeRegistrar(quotes={
        "gone.example": {"tld_supported": True, "available": True, "price": 12.98}})
    now = datetime.date(2026, 8, 25)
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar, now=now)
    written = json.load(open(out_path))
    row = written["rows"][0]
    assert row["status"] == "PURCHASED"
    assert row["price"] == 12.98
    assert row["expires_at"] == "2027-08-25"
    assert row["whois_privacy"] == "ON"
    assert row["auto_renew"] == "OFF"
    assert registrar.create_calls == [("gone.example", 1, acquire._registrant_contact())]


def test_reconcile_failure_errors_every_domain_row_without_quoting(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    registrar = FakeRegistrar(get_list_error=RuntimeError("registrar unreachable"))
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "REGISTRAR_ERROR"
    assert registrar.create_calls == []


# --- T38: sinkhole DNS - apex plus every observed name under it ------------

def _mcp_states(target_ids):
    return [{"target_id": t, "mcp_state": "MCP_OPEN"} for t in target_ids]


def test_purchase_points_apex_and_every_observed_subdomain_in_one_call(
        tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    snapshot_root = str(tmp_path / "snapshots")
    monkeypatch.setenv("DARKHOSTS_SNAPSHOT_DIR", snapshot_root)
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_IP", "203.0.113.99")
    targets = [
        {"target_id": "gone.example:443", "authority": "gone.example", "port": 443,
         "sources": [{"source": "shodan"}]},
        {"target_id": "sub.gone.example:443", "authority": "sub.gone.example",
         "port": 443, "sources": [{"source": "shodan"}]},
        # A different apex - must not leak into gone.example's record set.
        {"target_id": "other.example:443", "authority": "other.example", "port": 443,
         "sources": [{"source": "shodan"}]},
    ]
    _snapshot(snapshot_root, "2026-01-01-alpha", targets,
              _mcp_states(t["target_id"] for t in targets))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    registrar = FakeRegistrar(quotes={
        "gone.example": {"tld_supported": True, "available": True, "price": 9.0}})
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "PURCHASED"
    assert registrar.set_hosts_calls == [
        ("gone.example", [("@", "203.0.113.99"), ("sub", "203.0.113.99")])]
    assert written["rows"][0]["dns_records"] == [
        ["@", "203.0.113.99"], ["sub", "203.0.113.99"]]


def test_dry_run_never_issues_a_set_hosts_call(tmp_path, monkeypatch):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    snapshot_root = str(tmp_path / "snapshots")
    monkeypatch.setenv("DARKHOSTS_SNAPSHOT_DIR", snapshot_root)
    targets = [{"target_id": "sub.gone.example:443", "authority": "sub.gone.example",
                "port": 443, "sources": [{"source": "shodan"}]}]
    _snapshot(snapshot_root, "2026-01-01-alpha", targets,
              _mcp_states(t["target_id"] for t in targets))
    approvals = _write_approvals(tmp_path, [{"domain": "gone.example"}])
    registrar = FakeRegistrar(quotes={
        "gone.example": {"tld_supported": True, "available": True, "price": 9.0}})
    out_path = acquire.main(approvals, dry_run=True, registrar_client=registrar)
    written = json.load(open(out_path))
    assert written["rows"][0]["status"] == "DRY_RUN"
    assert registrar.set_hosts_calls == []


def test_a_purchase_still_happens_with_no_sinkhole_ip_and_records_are_pending(
        tmp_path, monkeypatch):
    """Registration IS the hold; routing is a later concern. But leaving the
    zone alone is NOT neutral: create() sends no Nameservers, so the registrar's
    default DNS answers with a PARKING PAGE - ads served to stale MCP clients
    still calling a name we hold defensively. So the zone is explicitly cleared:
    setHosts with zero records, name resolves to nothing, clients fail closed.
    The purchase must not be blocked and the run must say records are owed."""
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    monkeypatch.setattr(acquire, "ACQUIRE_SINKHOLE_IP", None)
    registrar = FakeRegistrar()
    approvals = _write_approvals(tmp_path, [{"domain": "apple.example"}])
    out_path = acquire.main(approvals, dry_run=False, registrar_client=registrar)
    row = json.load(open(out_path))["rows"][0]
    assert row["status"] == "PURCHASED"
    assert row["dns_records_pending"] is True
    # The zone is cleared, NOT left to the registrar's parking default.
    assert registrar.set_hosts_calls == [("apple.example", [])]
