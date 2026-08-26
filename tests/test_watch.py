"""watch.py re-checks known MCP names for takeoverability, DNS + RDAP only.

Offline by construction: the resolver and the HTTP client are both injected,
and the snapshot/watch directories are redirected into tmp_path.
"""
import asyncio
import json
import os

import pytest

import watch

CONTACT = "you@example.org"
BOOTSTRAP = {"services": [[["com"], ["https://rdap.example-registry.com"]]]}


class FakeResponse:
    def __init__(self, status_code, content=b""):
        self.status_code = status_code
        self.content = content

    def json(self):
        # Same shape as httpx: a non-JSON body raises rather than returning None.
        return json.loads(self.content)


class FakeClient:
    """plan: {url: FakeResponse}. Raises loudly on any unplanned GET, which is
    how a test notices the watcher started touching hosts it has no business
    touching."""

    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    async def get(self, url, headers=None):
        self.calls.append(url)
        return self._plan[url]


class FakeResolver:
    """plan: {host: dns dict}. resolve_host is bypassed entirely."""

    def __init__(self, plan):
        self.plan = plan


async def _fake_resolve_host(host, resolver, sleep_fn):
    return resolver.plan[host]


def _snapshot(root, name, targets, states):
    d = os.path.join(root, name)
    os.makedirs(d)
    with open(os.path.join(d, "01_seed.json"), "w") as f:
        json.dump({"targets": targets}, f)
    with open(os.path.join(d, "03_state.json"), "w") as f:
        json.dump(states, f)


def _census(root):
    """Two snapshots that between them cover every selection rule: an MCP name,
    a non-MCP name, a duplicate across snapshots, an IP authority whose real
    name is only in aliases, and a name on a target that no seed row matches.
    """
    _snapshot(root, "2026-01-01-alpha", [
        {"target_id": "live.example:443", "authority": "live.example",
         "port": 443, "sources": [{"source": "censys_web"}]},
        {"target_id": "gone.example:443", "authority": "gone.example",
         "port": 443, "sources": [{"source": "censys_web"}]},
        {"target_id": "notmcp.example:443", "authority": "notmcp.example",
         "port": 443, "sources": [{"source": "censys_web"}]},
    ], [
        {"target_id": "live.example:443", "mcp_state": "MCP_OPEN"},
        {"target_id": "gone.example:443", "mcp_state": "MCP_AUTH_PROTECTED"},
        {"target_id": "notmcp.example:443", "mcp_state": "NOT_MCP_UNVERIFIED"},
    ])
    _snapshot(root, "2026-01-02-beta", [
        # The host arm's shape: authority is the IP, and the buyable name is
        # only ever in aliases.
        {"target_id": "203.0.113.7:443", "authority": "203.0.113.7",
         "aliases": ["vhost.example"], "port": 443,
         "sources": [{"source": "shodan"}]},
        # Same name as alpha - watched once, credited to both snapshots.
        {"target_id": "gone.example:443", "authority": "gone.example",
         "port": 443, "sources": [{"source": "shodan"}]},
    ], [
        {"target_id": "203.0.113.7:443", "mcp_state": "MCP_OPEN"},
        {"target_id": "gone.example:443", "mcp_state": "MCP_OPEN"},
        {"target_id": "orphan.example:443", "mcp_state": "MCP_OPEN"},
    ])
    # A census that judged a name takeoverable. Its mcp_state is UNREACHABLE -
    # it was already dark when probed, so it can never be MCP-present.
    _snapshot(root, "2026-01-03-gamma", [
        {"target_id": "dark.example:443", "authority": "dark.example",
         "port": 443, "sources": [{"source": "registry:official"}]},
    ], [
        {"target_id": "dark.example:443", "mcp_state": "UNREACHABLE"},
    ])
    with open(os.path.join(root, "2026-01-03-gamma", "04_verdicts.json"), "w") as f:
        json.dump([{"target_id": "dark.example:443", "host": "dark.example",
                    "resolution_status": "NO_DNS", "rdap_status": "UNREGISTERED",
                    "verdict": {"takeoverable": True,
                                "method": "RDAP_UNREGISTERED",
                                "confidence": "high"}}], f)


DNS_OK = {"status": "OK", "a": ["203.0.113.10"], "aaaa": [], "cname_chain": []}
DNS_GONE = {"status": "NXDOMAIN", "a": [], "aaaa": [], "cname_chain": []}


def _run(tmp_path, monkeypatch, dns_plan, http_plan):
    monkeypatch.setattr(watch, "resolve_host", _fake_resolve_host)
    monkeypatch.setenv("DARKHOSTS_SNAPSHOT_DIR", str(tmp_path / "snapshots"))
    monkeypatch.setenv("DARKHOSTS_WATCH_DIR", str(tmp_path / "watch"))
    # A tmp_path default keeps this isolated from any real acquire/ directory
    # on disk - held_names() just sees "no such directory" and returns empty.
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    client = FakeClient(http_plan)
    asyncio.run(watch.main(CONTACT, progress=False, resolver=FakeResolver(dns_plan),
                           client=client, rdap_bootstrap=BOOTSTRAP))
    written = sorted((tmp_path / "watch").glob("*.json"))
    return json.load(open(written[-1])), client


def _acquire_log(root, date, rows_):
    d = os.path.join(root, "acquire")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{date}.json"), "w") as f:
        json.dump({"date": date, "dry_run": False, "rows": rows_}, f)
    return d


def test_watches_every_name_that_may_be_an_mcp(tmp_path):
    _census(str(tmp_path / "snapshots"))
    names = watch.watched_names(str(tmp_path / "snapshots"))
    # notmcp.example is the ONE exclusion: it answered, and there was no MCP in
    # the answer. The bare IP is not a buyable name, so it stays out too.
    assert sorted(names) == ["dark.example", "gone.example", "live.example",
                             "vhost.example"]
    # A name seen twice is watched once, but keeps both provenances.
    assert names["gone.example"] == ["2026-01-01-alpha", "2026-01-02-beta"]


def test_one_mcp_observation_outvotes_every_not_mcp_one(tmp_path):
    """A name answering NOT_MCP on :443 and MCP on :3000 is an MCP name. The
    exclusion is per-NAME, not per-target, so it needs every observation to
    agree - otherwise the port-scan arm's misses would silently drop hosts the
    registry arm found."""
    root = str(tmp_path / "snapshots")
    _snapshot(root, "2026-01-05-eps", [
        {"target_id": "two.example:443", "authority": "two.example", "port": 443,
         "sources": [{"source": "censys_web"}]},
        {"target_id": "two.example:3000", "authority": "two.example", "port": 3000,
         "sources": [{"source": "censys_web"}]},
    ], [
        {"target_id": "two.example:443", "mcp_state": "NOT_MCP_UNVERIFIED"},
        {"target_id": "two.example:3000", "mcp_state": "MCP_OPEN"},
    ])
    assert "two.example" in watch.watched_names(root)


@pytest.mark.parametrize("state", ["UNREACHABLE", "INDETERMINATE_TLS",
                                   "INDETERMINATE_WAF", "MCP_ENDPOINT_PROBE_FAILED"])
def test_could_not_tell_is_not_a_no(tmp_path, state):
    """UNREACHABLE is what a name looks like AFTER it goes dark - reading it as
    "not MCP" is how the first predicate excluded all 12 registry findings."""
    root = str(tmp_path / "snapshots")
    _snapshot(root, "2026-01-06-zeta", [
        {"target_id": "unsure.example:443", "authority": "unsure.example",
         "port": 443, "sources": [{"source": "censys_web"}]},
    ], [{"target_id": "unsure.example:443", "mcp_state": state}])
    assert "unsure.example" in watch.watched_names(root)


def test_an_ephemeral_tunnel_is_not_watched(tmp_path):
    """A quick-tunnel hostname is a rotating lease, not a domain anyone lets
    lapse - it is NXDOMAIN by design the moment the tunnel closes."""
    root = str(tmp_path / "snapshots")
    _snapshot(root, "2026-01-04-delta", [
        {"target_id": "abc-def-ghi.trycloudflare.com:443",
         "authority": "abc-def-ghi.trycloudflare.com", "port": 443,
         "sources": [{"source": "registry:official"}]},
    ], [{"target_id": "abc-def-ghi.trycloudflare.com:443", "mcp_state": "MCP_OPEN"}])
    assert "abc-def-ghi.trycloudflare.com" not in watch.watched_names(root)


def test_an_already_dark_name_with_a_verdict_stays_watched(tmp_path):
    """The 08-17 registry arm found 12 takeoverable names, every one of them
    UNREACHABLE - already dark when probed, so no MCP state to be present in.
    Selecting on MCP-present alone dropped all 12 silently. A watcher that
    loses the findings it exists to track is worse than no watcher.
    """
    _census(str(tmp_path / "snapshots"))
    names = watch.watched_names(str(tmp_path / "snapshots"))
    assert "dark.example" in names
    assert names["dark.example"] == ["2026-01-03-gamma"]


def test_flags_the_dark_name_and_leaves_the_live_one_alone(tmp_path, monkeypatch):
    _census(str(tmp_path / "snapshots"))
    dns_plan = {"live.example": DNS_OK, "vhost.example": DNS_OK,
                "gone.example": DNS_GONE, "dark.example": DNS_OK}
    # gone.example is a .example name, and only .com is in BOOTSTRAP, so a
    # registrable-domain lookup would go INCONCLUSIVE. Point it at .com instead.
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain",
                        lambda host: "gone.com")
    run, client = _run(tmp_path, monkeypatch, dns_plan,
                       {"https://rdap.example-registry.com/domain/gone.com":
                        FakeResponse(404)})

    assert run["names_watched"] == 4
    assert run["names_judged"] == 1
    assert [r["host"] for r in run["takeoverable"]] == ["gone.example"]
    assert run["takeoverable"][0]["verdict"]["method"] == "RDAP_UNREGISTERED"
    assert run["takeoverable"][0]["verdict"]["confidence"] == "high"
    # Provenance travels with the finding - a takeoverable name is only
    # actionable if you know which census claimed MCP was there.
    assert run["sources"]["gone.example"] == ["2026-01-01-alpha", "2026-01-02-beta"]
    # Provenance travels with the finding, and the split is published so a
    # caveat can cite a live denominator rather than one worked example.
    assert run["takeoverable"][0]["provenance"] == "CERT_OR_WEB_PROPERTY"
    assert run["takeoverable_by_provenance"] == {"CERT_OR_WEB_PROPERTY": 1}

    # THE boundary check: the only request made was to the registry. A name
    # that still resolves is never contacted, and neither is the dark one.
    assert client.calls == ["https://rdap.example-registry.com/domain/gone.com"]


def test_a_registered_dark_domain_is_not_takeoverable(tmp_path, monkeypatch):
    _census(str(tmp_path / "snapshots"))
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain",
                        lambda host: "gone.com")
    run, _ = _run(tmp_path, monkeypatch,
                  {"live.example": DNS_OK, "vhost.example": DNS_OK,
                   "gone.example": DNS_GONE, "dark.example": DNS_OK},
                  {"https://rdap.example-registry.com/domain/gone.com":
                   FakeResponse(200, b"{}")})
    assert run["takeoverable"] == []
    # It is still reported as dark-but-judged, not dropped: the next run needs
    # to be able to see it flip.
    assert [r["host"] for r in run["not_takeoverable"]] == ["gone.example"]


def test_report_diffs_against_the_previous_run(tmp_path, capsys):
    prev = {"date": "2026-01-01", "names_watched": 3, "takeoverable": [
        {"host": "was.example", "verdict": {"takeoverable": True,
         "method": "RDAP_UNREGISTERED", "confidence": "high"}}]}
    cur = {"date": "2026-01-02", "names_watched": 3, "takeoverable": [
        {"host": "now.example", "verdict": {"takeoverable": True,
         "method": "RDAP_UNREGISTERED", "confidence": "high"}}]}
    watch._report(cur, prev)
    out = capsys.readouterr().out
    assert "1 new, 1 resolved" in out
    assert "NEW" in out and "now.example" in out
    assert "RESOLVED" in out and "was.example" in out


def test_a_resolver_failure_is_not_a_dark_name(tmp_path, monkeypatch):
    """An ERROR status must not read as NXDOMAIN - a broken resolver would
    otherwise report the entire census as newly takeoverable."""
    _census(str(tmp_path / "snapshots"))

    async def blow_up(host, resolver, sleep_fn):
        raise OSError("resolver is down")

    monkeypatch.setattr(watch, "resolve_host", blow_up)
    monkeypatch.setenv("DARKHOSTS_SNAPSHOT_DIR", str(tmp_path / "snapshots"))
    monkeypatch.setenv("DARKHOSTS_WATCH_DIR", str(tmp_path / "watch"))
    monkeypatch.setenv("DARKHOSTS_ACQUIRE_DIR", str(tmp_path / "acquire"))
    client = FakeClient({})
    asyncio.run(watch.main(CONTACT, progress=False, resolver=FakeResolver({}),
                           client=client, rdap_bootstrap=BOOTSTRAP))
    run = json.load(open(sorted((tmp_path / "watch").glob("*.json"))[-1]))
    assert run["names_judged"] == 0
    assert run["takeoverable"] == []
    assert client.calls == []


def test_a_second_run_today_does_not_eat_this_mornings_baseline(tmp_path, monkeypatch):
    """The diff is the product, and the previous run is the only thing to diff
    against. A same-day re-run overwrote `<date>.json` once and destroyed it."""
    _census(str(tmp_path / "snapshots"))
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain", lambda host: "gone.com")
    dns_plan = {"live.example": DNS_OK, "vhost.example": DNS_OK,
                "gone.example": DNS_GONE, "dark.example": DNS_OK}
    http_plan = {"https://rdap.example-registry.com/domain/gone.com": FakeResponse(404)}
    _run(tmp_path, monkeypatch, dns_plan, http_plan)
    _run(tmp_path, monkeypatch, dns_plan, http_plan)
    written = sorted((tmp_path / "watch").glob("*.json"))
    assert len(written) == 2, [p.name for p in written]
    # The bare date must sort first, so _previous picks the later run.
    assert written[0].name.count("T") == 0 and "T" in written[1].name


def test_the_watcher_carries_the_lifecycle_without_special_casing_it(tmp_path, monkeypatch):
    """watch.py calls s4's judge verbatim and passes the verdict dict through
    untouched - which is exactly why the lifecycle lives INSIDE the verdict and
    not beside it in stage 4's row. Nothing here had to change to receive it.
    """
    _census(str(tmp_path / "snapshots"))
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain",
                        lambda host: "gone.com")
    run, _ = _run(tmp_path, monkeypatch,
                  {"live.example": DNS_OK, "vhost.example": DNS_OK,
                   "gone.example": DNS_GONE, "dark.example": DNS_OK},
                  {"https://rdap.example-registry.com/domain/gone.com":
                   FakeResponse(200, b'{"status": ["pending delete"]}')})

    # Still not takeoverable - it is registered today, just not for much longer.
    assert run["takeoverable"] == []
    life = run["not_takeoverable"][0]["verdict"]["rdap_lifecycle"]
    assert life["pending_release_reasons"] == ["pending_delete"]


# --- T39: a held name is HELD, not RESOLVED ---------------------------------

def test_a_purchased_domain_is_held_not_resolved(tmp_path, monkeypatch, capsys):
    """Once we buy gone.example and point it at the sinkhole it resolves
    again - the watcher must not read that as the real owner having fixed it.
    """
    _census(str(tmp_path / "snapshots"))
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain",
                        lambda host: "gone.com")
    _acquire_log(str(tmp_path), "2026-01-10",
                [{"domain": "gone.example", "status": "PURCHASED"}])

    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    previous = {"date": "2026-01-09", "names_watched": 4, "takeoverable": [
        {"host": "gone.example", "verdict": {"takeoverable": True,
         "method": "RDAP_UNREGISTERED", "confidence": "high"}}]}
    (watch_dir / "2026-01-09.json").write_text(json.dumps(previous))

    dns_plan = {"live.example": DNS_OK, "vhost.example": DNS_OK,
                "gone.example": DNS_OK, "dark.example": DNS_OK}
    run, client = _run(tmp_path, monkeypatch, dns_plan, {})

    # Held before it is even resolved or judged - no DNS-dark/platform check,
    # no RDAP lookup, wasted on a name we already hold.
    assert run["names_judged"] == 0
    assert run["takeoverable"] == []
    assert run["not_takeoverable"] == []
    assert [r["host"] for r in run["held"]] == ["gone.example"]
    assert client.calls == []

    out = capsys.readouterr().out
    assert "0 resolved" in out
    assert "RESOLVED" not in out
    assert "HELD" in out and "gone.example" in out


def test_a_claimed_tenant_slot_is_held(tmp_path, monkeypatch):
    """The tenant lane holds <slot>.<platform suffix> - Vercel's own
    generated hostname for the claimed project - derived from platforms.json's
    cname_patterns so the two definitions of "on this platform" can't drift.
    """
    root = str(tmp_path / "snapshots")
    _snapshot(root, "2026-01-08-eta", [
        {"target_id": "foo-bar.vercel.app:443", "authority": "foo-bar.vercel.app",
         "port": 443, "sources": [{"source": "censys_web"}]},
    ], [{"target_id": "foo-bar.vercel.app:443", "mcp_state": "MCP_OPEN"}])
    _acquire_log(str(tmp_path), "2026-01-10",
                [{"platform": "vercel", "slot": "foo-bar", "status": "CLAIMED"}])

    run, client = _run(tmp_path, monkeypatch, {}, {})
    assert [r["host"] for r in run["held"]] == ["foo-bar.vercel.app"]
    assert run["names_judged"] == 0
    assert client.calls == []


def test_a_name_the_real_owner_fixed_still_reports_resolved(tmp_path, monkeypatch, capsys):
    """No acquire log at all - the pre-T39 RESOLVED path must not regress."""
    _census(str(tmp_path / "snapshots"))
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain",
                        lambda host: "gone.com")
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    previous = {"date": "2026-01-09", "names_watched": 4, "takeoverable": [
        {"host": "gone.example", "verdict": {"takeoverable": True,
         "method": "RDAP_UNREGISTERED", "confidence": "high"}}]}
    (watch_dir / "2026-01-09.json").write_text(json.dumps(previous))

    dns_plan = {"live.example": DNS_OK, "vhost.example": DNS_OK,
                "gone.example": DNS_OK, "dark.example": DNS_OK}
    run, _ = _run(tmp_path, monkeypatch, dns_plan, {})

    assert run["held"] == []
    out = capsys.readouterr().out
    assert "1 resolved" in out
    assert "RESOLVED" in out and "gone.example" in out


DNS_ON_PLATFORM = {"status": "OK", "a": ["203.0.113.10"], "aaaa": [],
                   "cname_chain": ["cname.vercel-dns.com"]}


def test_a_resolving_platform_row_says_RESOLVES_not_null(tmp_path, monkeypatch):
    """The platform lane's rows must carry a resolution_status, like every other.

    `_live_platform_hosts` appends `(host, dns, None)` at s4_takeover.py:136,
    where the third slot is the DARK reason and None means "not dark, take the
    resolving lane". Stage 4 consumes that signal and never persists it. The
    watcher persisted it verbatim as `resolution_status`, so 3,508 of the
    2026-08-26 baseline's 4,426 rows said `null` - and the per-row property
    documented in watch.py, `resolution_status == "RESOLVES"` means not dark,
    was true of no row in the file. Two of those nulls were HIGH-graded claims.

    Asserted as an invariant over every row, not just this one: the bug was
    found in `takeoverable` but lived in 79% of the output.
    """
    _census(str(tmp_path / "snapshots"))
    dns_plan = {"live.example": DNS_ON_PLATFORM, "vhost.example": DNS_OK,
                "gone.example": DNS_GONE, "dark.example": DNS_OK}
    monkeypatch.setattr(watch.s4_takeover, "_registrable_domain",
                        lambda host: "gone.com")
    run, _ = _run(tmp_path, monkeypatch, dns_plan, {
        "https://rdap.example-registry.com/domain/gone.com": FakeResponse(404),
        "https://live.example/": FakeResponse(200, b"<h1>a real site</h1>"),
    })

    rows = run["takeoverable"] + run["not_takeoverable"]
    assert [r["host"] for r in rows if r["resolution_status"] == "RESOLVES"] \
        == ["live.example"]
    assert all(r["resolution_status"] for r in rows)
    # The dark row keeps its own reason - `or "RESOLVES"` must not flatten it.
    assert [r["resolution_status"] for r in rows if r["host"] == "gone.example"] \
        == ["NO_DNS"]
