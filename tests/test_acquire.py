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


# `via` names the mechanism s4_takeover judged. It cannot supply a domain or a
# slot, so it validates the routing rather than replacing it - and a row that
# contradicts itself is rejected rather than guessed at, because guessing on a
# spend path is how you buy the wrong thing.
_OK = {"tld_supported": True, "available": True, "price": 9.0}


def _one(tmp_path, monkeypatch, rows, **kw):
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    monkeypatch.setenv("DARKHOSTS_SNAPSHOT_DIR", str(tmp_path / "snap"))
    os.makedirs(tmp_path / "snap", exist_ok=True)
    approvals = _write_approvals(tmp_path, rows)
    registrar = kw.pop("registrar", None) or FakeRegistrar()
    out_path = acquire.main(approvals, registrar_client=registrar, **kw)
    return json.load(open(out_path)), registrar


def test_via_matching_the_row_shape_is_routed_normally(tmp_path, monkeypatch):
    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "apple.example", "via": "rdap", "grade": "HIGH"}],
                    dry_run=False, registrar=FakeRegistrar(quotes={"apple.example": _OK}))
    assert out["rows"][0]["status"] == "PURCHASED"
    assert reg.create_calls[0][0] == "apple.example"


def test_grade_and_via_are_recorded_on_the_output_row(tmp_path, monkeypatch):
    """Audit, not policy: the log must show what evidence the purchase rested
    on, so a MEDIUM that later turns out badly is traceable to its grade. The
    grade deliberately does NOT gate the buy - the registrar's availability
    answer is fact where the grade is our inference, and the human who
    confirmed the finding is what authorises the spend."""
    out, _ = _one(tmp_path, monkeypatch,
                  [{"domain": "apple.example", "via": "rdap", "grade": "MEDIUM"}],
                  dry_run=False, registrar=FakeRegistrar(quotes={"apple.example": _OK}))
    row = out["rows"][0]
    assert row["status"] == "PURCHASED"      # MEDIUM does NOT block the buy
    assert row["grade"] == "MEDIUM" and row["via"] == "rdap"


def test_a_via_contradicting_the_row_shape_is_rejected(tmp_path, monkeypatch):
    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "apple.example", "via": "tenant_slot"}],
                    dry_run=False, registrar=FakeRegistrar(quotes={"apple.example": _OK}))
    row = out["rows"][0]
    assert row["status"] == "VIA_MISMATCH"
    assert "tenant_slot" in row["reason"]
    assert reg.create_calls == []           # nothing bought


def test_an_unknown_via_is_rejected_rather_than_ignored(tmp_path, monkeypatch):
    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "apple.example", "via": "carrier_pigeon"}],
                    dry_run=False, registrar=FakeRegistrar(quotes={"apple.example": _OK}))
    assert out["rows"][0]["status"] == "VIA_MISMATCH"
    assert reg.create_calls == []


def test_a_platform_row_carrying_the_domain_lane_via_is_rejected(tmp_path, monkeypatch):
    out, _ = _one(tmp_path, monkeypatch,
                  [{"platform": "vercel", "slot": "foo-bar", "via": "rdap"}])
    assert out["rows"][0]["status"] == "VIA_MISMATCH"


def test_tenant_slot_and_custom_domain_both_mean_the_platform_lane(tmp_path, monkeypatch):
    out, _ = _one(tmp_path, monkeypatch, [
        {"platform": "vercel", "slot": "a-slot", "via": "tenant_slot"},
        {"platform": "vercel", "slot": "b-slot", "custom_domain": "x.example",
         "via": "custom_domain"},
    ])
    assert [r["status"] for r in out["rows"]] == ["DRY_RUN", "DRY_RUN"]


def test_a_row_with_no_via_still_works(tmp_path, monkeypatch):
    """The field is optional and older approvals files predate it."""
    out, _ = _one(tmp_path, monkeypatch, [{"domain": "apple.example"}],
                  dry_run=False, registrar=FakeRegistrar(quotes={"apple.example": _OK}))
    assert out["rows"][0]["status"] == "PURCHASED"


def test_a_conflicting_row_does_not_drag_a_good_row_down(tmp_path, monkeypatch):
    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "apple.example", "via": "rdap"},
                     {"domain": "bad.example", "via": "tenant_slot"}],
                    dry_run=False,
                    registrar=FakeRegistrar(quotes={"apple.example": _OK,
                                                    "bad.example": _OK}))
    by_domain = {r["domain"]: r["status"] for r in out["rows"]}
    assert by_domain == {"apple.example": "PURCHASED", "bad.example": "VIA_MISMATCH"}
    assert [c[0] for c in reg.create_calls] == ["apple.example"]


def test_every_via_mismatch_status_is_in_the_closed_vocabulary(tmp_path, monkeypatch):
    out, _ = _one(tmp_path, monkeypatch, [{"domain": "a.example", "via": "nope"}])
    assert out["rows"][0]["status"] in acquire.ALL_STATUSES


# A REGISTRAR_ERROR that does not say WHY is a mystery, and these get handled by
# hand. The status alone cannot distinguish a .co.za rejected for extended
# attributes we never send from an expired API key from a network blip.
def test_a_failed_create_carries_the_registrars_own_words(tmp_path, monkeypatch):
    err = acquire.NamecheapError(
        "namecheap.domains.create",
        ["Extended attributes required for this TLD"])
    out, reg = _one(tmp_path, monkeypatch, [{"domain": "abcleitner.stemahead.co.za"}],
                    dry_run=False, registrar=FakeRegistrar(create_error=err))
    row = out["rows"][0]
    assert row["status"] == "REGISTRAR_ERROR"
    assert "Extended attributes required" in row["reason"]


def test_a_failed_create_does_not_stop_the_rows_after_it(tmp_path, monkeypatch):
    """Isolation is the whole point: one ccTLD we cannot register must not cost
    us the holds we CAN take."""
    class OneBadDomain(FakeRegistrar):
        def create(self, domain, years, contact):
            self.create_calls.append((domain, years, contact))
            if domain.endswith(".co.za"):
                raise acquire.NamecheapError("namecheap.domains.create", ["nope"])
            return {"charged_amount": self.quote(domain).get("price")}

    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "a.co.za"}, {"domain": "b.example"}],
                    dry_run=False, registrar=OneBadDomain())
    by_domain = {r["domain"]: r["status"] for r in out["rows"]}
    assert by_domain == {"a.co.za": "REGISTRAR_ERROR", "b.example": "PURCHASED"}
    assert [c[0] for c in reg.create_calls] == ["a.co.za", "b.example"]


def test_a_failed_quote_says_it_was_the_quote(tmp_path, monkeypatch):
    class NoQuote(FakeRegistrar):
        def quote(self, domain):
            raise acquire.NamecheapError("namecheap.domains.check", ["rate limited"])

    out, _ = _one(tmp_path, monkeypatch, [{"domain": "a.example"}],
                  dry_run=False, registrar=NoQuote())
    row = out["rows"][0]
    assert row["status"] == "REGISTRAR_ERROR"
    assert "quote failed" in row["reason"] and "rate limited" in row["reason"]


def test_an_unknown_held_set_says_so_rather_than_just_erroring(tmp_path, monkeypatch):
    out, _ = _one(tmp_path, monkeypatch, [{"domain": "a.example"}], dry_run=False,
                  registrar=FakeRegistrar(get_list_error=RuntimeError("boom")))
    row = out["rows"][0]
    assert row["status"] == "REGISTRAR_ERROR"
    assert "getList" in row["reason"]


# s4_takeover._registrable_domain answers `vercel.app` for thing.vercel.app and
# `github.io` for app.github.io. The platform lane covers the first because
# platforms.json names it; nothing covers the second.
@pytest.mark.parametrize("suffix", ["github.io", "uk.com", "co.za", "herokuapp.com"])
def test_a_bare_public_suffix_is_refused_before_any_registrar_call(
        suffix, tmp_path, monkeypatch):
    out, reg = _one(tmp_path, monkeypatch, [{"domain": suffix}], dry_run=False)
    row = out["rows"][0]
    assert row["status"] == "NOT_A_REGISTRABLE_DOMAIN"
    assert suffix in row["reason"]
    assert reg.create_calls == []


def test_a_real_name_under_a_multi_label_ccdtld_still_buys(tmp_path, monkeypatch):
    """The refusal must not swallow the very name that motivated it."""
    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "stemahead.co.za"}], dry_run=False)
    assert out["rows"][0]["status"] == "PURCHASED"
    assert reg.create_calls[0][0] == "stemahead.co.za"


def test_the_refusal_does_not_strand_the_rows_after_it(tmp_path, monkeypatch):
    out, reg = _one(tmp_path, monkeypatch,
                    [{"domain": "github.io"}, {"domain": "b.example"}],
                    dry_run=False)
    by_domain = {r["domain"]: r["status"] for r in out["rows"]}
    assert by_domain == {"github.io": "NOT_A_REGISTRABLE_DOMAIN",
                         "b.example": "PURCHASED"}


def test_the_psl_lookup_never_reaches_the_network(tmp_path, monkeypatch):
    """suffix_list_urls=() or a run silently depends on a PSL download."""
    assert acquire._PSL.suffix_list_urls == ()


# --- preflight -------------------------------------------------------------

def _unset_all(monkeypatch):
    for name in (acquire.NAMECHEAP_VARS + acquire.RAILWAY_VARS
                 + acquire.VERCEL_VARS + acquire._REGISTRANT_ATTRS):
        monkeypatch.setattr(acquire, name, None)


def test_a_live_railway_batch_names_every_missing_setting_at_once(tmp_path, monkeypatch):
    """One ConfigError listing all three, not one doomed API call per row."""
    _unset_all(monkeypatch)
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acq"))
    path = _write_approvals(tmp_path, [{"platform": "railway", "slot": "s"}])
    with pytest.raises(acquire.ConfigError) as exc:
        acquire.main(path, dry_run=False)
    for name in acquire.RAILWAY_VARS:
        assert name in str(exc.value)
    # nothing ran, so nothing was written
    assert not os.path.isdir(tmp_path / "acq")


def test_a_dry_platform_run_needs_no_token(tmp_path, monkeypatch):
    """No platform client is ever built in a dry run, so demanding a token
    would refuse a batch that makes no calls at all."""
    _unset_all(monkeypatch)
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acq"))
    path = _write_approvals(tmp_path, [{"platform": "railway", "slot": "s"}])
    out = json.load(open(acquire.main(path, dry_run=True)))
    assert [r["status"] for r in out["rows"]] == ["DRY_RUN"]


def test_a_domain_row_needs_the_registrar_even_dry(tmp_path, monkeypatch):
    """The getList reconcile runs in both modes."""
    _unset_all(monkeypatch)
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acq"))
    path = _write_approvals(tmp_path, [{"domain": "a.example"}])
    with pytest.raises(acquire.ConfigError, match="NAMECHEAP_API_KEY"):
        acquire.main(path, dry_run=True)
    # ...but the registrant contact is only used by create, so a dry run
    # does not ask for it
    with pytest.raises(acquire.ConfigError) as exc:
        acquire.main(path, dry_run=True)
    assert "ACQUIRE_REGISTRANT_EMAIL" not in str(exc.value)
    with pytest.raises(acquire.ConfigError, match="ACQUIRE_REGISTRANT_EMAIL"):
        acquire.main(path, dry_run=False)


def test_a_railway_only_batch_is_not_asked_for_registrar_credentials(tmp_path, monkeypatch):
    _unset_all(monkeypatch)
    monkeypatch.setattr(acquire, "RAILWAY_TOKEN", "t")
    monkeypatch.setattr(acquire, "RAILWAY_PROJECT_ID", "p")
    monkeypatch.setattr(acquire, "RAILWAY_ENVIRONMENT_ID", "e")
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acq"))
    path = _write_approvals(tmp_path, [{"platform": "railway", "slot": "s"}])
    acquire.preflight(json.load(open(path)), dry_run=False)  # no raise


def test_a_caller_supplying_its_own_client_is_not_asked_for_env(tmp_path, monkeypatch):
    """Every other test in this file relies on this: a FakeRegistrar has
    already solved auth, so that lane is not checked."""
    _unset_all(monkeypatch)
    acquire.preflight([{"domain": "a.example"}], dry_run=False,
                      has_registrar_client=True)  # no raise
