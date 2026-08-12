"""T17: stage 2b, the targeted attribution pass over the unlocated/OAuth
queues. Offline throughout - FakeClient below never opens a socket; the
golden section is coupled to the real (gitignored) data/02_captures.jsonl and
skips loudly, same pattern as tests/test_s3_golden.py.
"""
import collections
import json
import pathlib

import pytest

from darkhosts.stages import s2b_attribution as s2b

CONTACT = "you@example.org"


async def NO_SLEEP(seconds):
    return None


def _capture(target_id=None, host=None, ip=None, port=443, path="/mcp", method="POST",
            layer_reached="http", http_status=200, headers=None, body="", target_id_field=True):
    rec = {
        "ip": ip, "port": port, "host": host, "path": path, "method": method,
        "layer_reached": layer_reached, "dns": {"status": "OK", "a": [ip] if ip else [],
                                                "aaaa": [], "cname_chain": []},
        "http_status": http_status, "headers": headers or {}, "body_snippet": body,
        "tier": None, "error": None, "cert_valid": True, "observed_at": "2026-01-01T00:00:00Z",
    }
    if target_id_field:
        rec["target_id"] = target_id or f"{host or ip}:{port}"
    return rec


# ---- offline harvest ------------------------------------------------------

def test_harvest_hints_finds_cross_target_resource_metadata():
    # a.example.com's OWN 401 names b.example.com's endpoint - the cross-
    # target case T15's same-target-only harvest deliberately ignores.
    captures = [
        _capture(host="a.example.com", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://b.example.com/'
                                 '.well-known/oauth-protected-resource/api/mcp"'}),
    ]
    grouped = s2b.group_by_target(captures)
    hints = s2b.harvest_hints(grouped)
    assert len(hints) == 1
    target_id, url, implied_host, implied_path = hints[0]
    assert target_id == "a.example.com:443"
    assert implied_host == "b.example.com"
    assert implied_path == "/api/mcp"


def test_harvest_stats_counts_targets_urls_hostnames_and_path_suffixed():
    captures = [
        _capture(host="a.example.com", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://h1/.well-known/'
                                 'oauth-protected-resource/mcp"'}),
        # same URL again, from a different target - dedupes as one distinct URL.
        _capture(host="b.example.com", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://h1/.well-known/'
                                 'oauth-protected-resource/mcp"'}),
        # bare marker, no path suffix - implies "/", not counted as path-suffixed.
        _capture(host="c.example.com", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://h2/.well-known/'
                                 'oauth-protected-resource"'}),
        # no resource_metadata at all.
        _capture(host="d.example.com", http_status=401, headers={"www-authenticate": "Bearer"}),
    ]
    grouped = s2b.group_by_target(captures)
    stats = s2b.harvest_stats(s2b.harvest_hints(grouped))
    assert stats == {
        "targets_with_resource_metadata": 3,
        "distinct_urls": 2,
        "distinct_hostnames": 2,
        "path_suffixed_urls": 1,
    }


def test_parse_rfc9728_strips_wellknown_segment_losslessly():
    # T17 AC2, using the shared parser this module re-exports.
    implied = s2b.parse_rfc9728(
        "https://h/.well-known/oauth-protected-resource/api/mcp")
    assert implied == ("h", "/api/mcp")
    assert s2b.parse_rfc9728("https://h/.well-known/oauth-protected-resource") == ("h", "/")


# ---- attribution queue (RFC 9728-implied pairs never proved) -------------

def test_attribution_queue_classifies_untried_host_vs_untried_path():
    captures = [
        # names a hostname this census never touched at all.
        _capture(host="known.example.com", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://never-seen.example.com/'
                                 '.well-known/oauth-protected-resource/mcp"'}),
        # this hostname WAS tried, just not at this path.
        _capture(target_id="tried.example.com:443", host="tried.example.com", path="/",
                 http_status=401, headers={
                     "www-authenticate": 'Bearer resource_metadata="https://tried.example.com/'
                                          '.well-known/oauth-protected-resource/api/mcp"'}),
    ]
    grouped = s2b.group_by_target(captures)
    queue = s2b.build_attribution_queue(grouped)
    by_host = {q["host"]: q for q in queue}
    assert by_host["never-seen.example.com"]["kind"] == "untried_host"
    assert by_host["never-seen.example.com"]["path"] == "/mcp"
    assert by_host["tried.example.com"]["kind"] == "untried_path"
    assert by_host["tried.example.com"]["path"] == "/api/mcp"


def test_attribution_queue_excludes_pairs_already_proved():
    captures = [
        _capture(host="a.example.com", path="/api/mcp", http_status=200),
        _capture(target_id="a.example.com:443", host="a.example.com", path="/",
                 http_status=401, headers={
                     "www-authenticate": 'Bearer resource_metadata="https://a.example.com/'
                                          '.well-known/oauth-protected-resource/api/mcp"'}),
    ]
    grouped = s2b.group_by_target(captures)
    queue = s2b.build_attribution_queue(grouped)
    # /api/mcp on a.example.com already has an HTTP-layer capture - not requeued.
    assert queue == []


def test_attribution_queue_deduplicates_repeated_hints():
    captures = [
        _capture(target_id="a:443", host="a.example.com", path="/x", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://z.example.com/'
                                 '.well-known/oauth-protected-resource/mcp"'}),
        _capture(target_id="b:443", host="b.example.com", path="/y", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://z.example.com/'
                                 '.well-known/oauth-protected-resource/mcp"'}),
    ]
    grouped = s2b.group_by_target(captures)
    queue = s2b.build_attribution_queue(grouped)
    assert len(queue) == 1
    assert queue[0] == {"host": "z.example.com", "path": "/mcp", "kind": "untried_host"}


# ---- well-known pilot queue (ranking + cap) --------------------------------

def _cors(both=True):
    if both:
        return {"access-control-expose-headers": "mcp-session-id, www-authenticate"}
    return {"access-control-expose-headers": "mcp-session-id"}


def test_path_specific_challenge_names_the_one_challenged_path():
    captures = [
        _capture(target_id="t:443", host="h.example.com", path="/", http_status=200, headers={}),
        _capture(target_id="t:443", host="h.example.com", path="/mcp", http_status=401,
                 headers={"www-authenticate": "Bearer"}),
    ]
    assert s2b.path_specific_challenge_path(captures) == "/mcp"


def test_global_challenge_on_every_path_names_nothing():
    # Metabase/phoenix-mcp pattern: every path challenges - carries no
    # locating information, must fall back to resource_metadata instead.
    captures = [
        _capture(target_id="t:443", host="h.example.com", path="/", http_status=401,
                 headers={"www-authenticate": "Bearer"}),
        _capture(target_id="t:443", host="h.example.com", path="/mcp", http_status=401,
                 headers={"www-authenticate": "Bearer"}),
    ]
    assert s2b.path_specific_challenge_path(captures) is None


def test_wellknown_queue_skips_targets_already_self_located_by_path_specific_challenge():
    captures = [
        _capture(target_id="t:443", host="h.example.com", path="/", http_status=200,
                 headers=_cors(both=True)),
        _capture(target_id="t:443", host="h.example.com", path="/mcp", http_status=401,
                 headers={"www-authenticate": "Bearer", **_cors(both=True)}),
    ]
    grouped = s2b.group_by_target(captures)
    # Would otherwise queue via the dual-CORS signal - but it already self-
    # locates via the single-path challenge, so no fetch is needed.
    assert s2b.build_wellknown_queue(grouped, limit=10) == []


def test_wellknown_queue_ranks_dual_cors_signal_before_bare_401():
    captures = [
        _capture(target_id="bare401:443", host="bare401.example.com", http_status=401, headers={}),
        _capture(target_id="dualcors:443", host="dualcors.example.com", http_status=404,
                 headers=_cors(both=True)),
    ]
    grouped = s2b.group_by_target(captures)
    queue = s2b.build_wellknown_queue(grouped, limit=10)
    assert [q["target_id"] for q in queue] == ["dualcors:443", "bare401:443"]


def test_wellknown_queue_excludes_located_targets():
    # HANDSHAKE evidence (a real result) means this target is already located -
    # never queued for a well-known fetch regardless of any other header.
    captures = [
        _capture(target_id="located:443", host="located.example.com", http_status=200,
                 headers=_cors(both=True),
                 body='{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"x"}}}'),
    ]
    grouped = s2b.group_by_target(captures)
    assert s2b.build_wellknown_queue(grouped, limit=10) == []


def test_wellknown_queue_excludes_targets_with_neither_signal():
    captures = [
        _capture(target_id="plain:443", host="plain.example.com", http_status=404, headers={}),
    ]
    grouped = s2b.group_by_target(captures)
    assert s2b.build_wellknown_queue(grouped, limit=10) == []


def test_wellknown_queue_respects_the_pilot_limit():
    captures = [
        _capture(target_id=f"t{i}:443", host=f"h{i}.example.com", http_status=401, headers={})
        for i in range(5)
    ]
    grouped = s2b.group_by_target(captures)
    assert len(s2b.build_wellknown_queue(grouped, limit=3)) == 3
    assert len(s2b.build_wellknown_queue(grouped, limit=None)) == 5  # under config default (69)


# ---- run(): the actual new requests, via an injected client --------------

class _FakeRequest:
    def __init__(self, method, url, headers=None, json=None, extensions=None):
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.json = json
        self.extensions = extensions or {}


class FakeStreamResponse:
    def __init__(self, status_code, headers, body=b""):
        self.status_code = status_code
        self.headers = headers
        self._body = body
        self.has_redirect_location = False
        self.next_request = None

    async def aiter_bytes(self):
        yield self._body

    async def aiter_lines(self):
        return
        yield  # pragma: no cover - never a text/event-stream fixture here

    async def aclose(self):
        pass


class FakeClient:
    """plan: {(method, url): FakeStreamResponse}. Raises ConnectError (never
    KeyError) on an unplanned URL, so a stray/forbidden request fails loudly
    instead of silently succeeding."""

    def __init__(self, plan):
        self._plan = plan
        self.calls = []

    def build_request(self, method, url, headers=None, json=None, extensions=None):
        return _FakeRequest(method, url, headers=headers, json=json, extensions=extensions)

    async def send(self, request, stream=True, follow_redirects=False):
        import httpx
        self.calls.append((request.method, request.url))
        resp = self._plan.get((request.method, request.url))
        if resp is None:
            raise httpx.ConnectError("connection refused")
        # Real httpx stamps the response with the request that produced it;
        # production reads resp.url to record where a redirect chain ended.
        resp.url = httpx.URL(request.url)
        return resp


def _run(tmp_path, client, contact=CONTACT, pilot_limit=None, captures=None):
    captures_path = tmp_path / "02_captures.jsonl"
    with open(captures_path, "w") as f:
        for c in (captures or []):
            f.write(json.dumps(c) + "\n")
    result = s2b.run(input_path=str(captures_path), output_path=str(captures_path),
                     contact=contact, client=client, sleep_fn=NO_SLEEP,
                     pilot_limit=pilot_limit)
    from darkhosts.util_io import read_jsonl
    return result, read_jsonl(str(captures_path))


def test_missing_contact_raises_before_any_request(tmp_path):
    with pytest.raises(ValueError):
        _run(tmp_path, client=FakeClient({}), contact=None)


def test_missing_client_raises_never_constructs_its_own():
    with pytest.raises(ValueError):
        s2b.run(input_path="/dev/null", contact=CONTACT, client=None)


def test_wellknown_pilot_issues_at_most_two_requests_and_stops_on_success(tmp_path):
    captures = [
        _capture(target_id="a:443", host="a.example.com", http_status=401, headers={}),
    ]
    plan = {
        ("GET", "https://a.example.com:443/.well-known/oauth-protected-resource/mcp"):
            FakeStreamResponse(404, {}),
        ("GET", "https://a.example.com:443/.well-known/oauth-protected-resource"):
            FakeStreamResponse(200, {"content-type": "application/json"}, body=b'{"resource":"x"}'),
    }
    client = FakeClient(plan)
    result, out_captures = _run(tmp_path, client=client, captures=captures)
    assert result["wellknown_requests_made"] == 2
    assert len(client.calls) == 2
    new = [c for c in out_captures if c["path"].startswith("/.well-known")]
    assert len(new) == 2
    assert all(c["method"] == "GET" for c in new)


def test_wellknown_pilot_stops_after_first_success(tmp_path):
    captures = [
        _capture(target_id="a:443", host="a.example.com", http_status=401, headers={}),
    ]
    plan = {
        ("GET", "https://a.example.com:443/.well-known/oauth-protected-resource/mcp"):
            FakeStreamResponse(200, {"content-type": "application/json"}, body=b'{}'),
    }
    client = FakeClient(plan)
    result, out_captures = _run(tmp_path, client=client, captures=captures)
    assert result["wellknown_requests_made"] == 1
    assert len(client.calls) == 1


def test_bare_401_with_no_challenge_header_is_queued_not_dropped(tmp_path):
    # AC4: no WWW-Authenticate at all must not be a silent negative - it
    # reaches the well-known queue, never skipped as already-classified-dead.
    captures = [
        _capture(target_id="bare:443", host="bare.example.com", http_status=401, headers={}),
    ]
    grouped = s2b.group_by_target(captures)
    queue = s2b.build_wellknown_queue(grouped, limit=10)
    assert [q["target_id"] for q in queue] == ["bare:443"]


def test_attribution_pair_posts_initialize_and_records_capture(tmp_path):
    captures = [
        _capture(target_id="a:443", host="a.example.com", path="/", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://z.example.com/'
                                 '.well-known/oauth-protected-resource/mcp"'}),
    ]
    plan = {
        ("POST", "https://z.example.com:443/mcp"): FakeStreamResponse(
            200, {"content-type": "application/json"},
            body=b'{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"z"}}}'),
    }
    client = FakeClient(plan)
    result, out_captures = _run(tmp_path, client=client, captures=captures)
    assert result["attribution_requests_made"] == 1
    posted = [c for c in out_captures if c["method"] == "POST" and c["host"] == "z.example.com"]
    assert len(posted) == 1
    assert posted[0]["path"] == "/mcp"


def test_run_never_issues_options_or_wellknown_discovery_requests(tmp_path):
    captures = [
        _capture(target_id="a:443", host="a.example.com", http_status=401, headers={}),
        _capture(target_id="b:443", host="b.example.com", path="/", http_status=401, headers={
            "www-authenticate": 'Bearer resource_metadata="https://c.example.com/'
                                 '.well-known/oauth-protected-resource/mcp"'}),
    ]
    plan = {
        ("GET", "https://a.example.com:443/.well-known/oauth-protected-resource/mcp"):
            FakeStreamResponse(404, {}),
        ("GET", "https://a.example.com:443/.well-known/oauth-protected-resource"):
            FakeStreamResponse(404, {}),
        ("POST", "https://c.example.com:443/mcp"): FakeStreamResponse(404, {}),
    }
    client = FakeClient(plan)
    _run(tmp_path, client=client, captures=captures)
    methods = {m for m, _ in client.calls}
    assert methods <= {"GET", "POST"}
    assert all("robots.txt" not in u and "sitemap" not in u for _, u in client.calls)


def test_all_usable_names_are_fanned_out_uncapped_supersedes_host_cap_raise():
    # T17 req 5 ("raise MAX_HOSTS_PER_IP from 3 to 5") predates T16's
    # architecture change: every usable name now becomes its OWN target
    # (adapters._usable_names is explicitly uncapped), a strict superset of
    # raising a per-IP cap from 3 to 5. Nothing to build here - verify the
    # invariant directly against the real adapter.
    from darkhosts import adapters
    record = {
        "ip_str": "9.9.9.9", "port": 443,
        "hostnames": [f"tenant{i}.example.com" for i in range(8)],
    }
    names = adapters._usable_names(record)
    assert len(names) == 8  # not capped at 3 or 5


# ---- golden: coupled to the real data/02_captures.jsonl, skip loudly ------

REPO = pathlib.Path(__file__).resolve().parent.parent
CAPTURES = REPO / "data" / "02_captures.jsonl"
GOLDEN = REPO / "tests" / "fixtures" / "t17_reference" / "attribution_reference.json"
BASELINE_LINES = 58450  # recorded in tests/fixtures/t17_reference/README.md


def _baseline_ok():
    if not CAPTURES.exists():
        return False, f"{CAPTURES} absent (live capture data not present in this checkout)"
    with open(CAPTURES) as f:
        n = sum(1 for _ in f)
    if n != BASELINE_LINES:
        return False, (
            f"02_captures.jsonl is {n} lines, golden fixture was generated from "
            f"{BASELINE_LINES}. Regenerate tests/fixtures/t17_reference/"
            f"attribution_reference.json from the new baseline IN ITS OWN COMMIT, "
            f"then bump BASELINE_LINES here.")
    return True, ""


def test_harvest_matches_golden_on_the_frozen_baseline():
    ok, why = _baseline_ok()
    if not ok:
        pytest.skip(why)
    from darkhosts.util_io import read_jsonl
    gold = json.load(open(GOLDEN))
    captures = read_jsonl(str(CAPTURES))
    grouped = s2b.group_by_target(captures)
    assert len(grouped) == gold["target_count"]
    hints = s2b.harvest_hints(grouped)
    assert s2b.harvest_stats(hints) == gold["harvest_stats"]
    assert len(s2b.build_attribution_queue(grouped)) == gold["attribution_queue_size"]
    assert len(s2b.build_wellknown_queue(grouped)) == gold["wellknown_queue_size"]


def test_golden_reproduces_t17_prose_figures_under_the_old_ip_port_grouping():
    # Cross-check against the story's own cited numbers (736/484/439/266),
    # which were measured by (ip, port) - see the fixture README for why
    # stage 2b itself groups by target_id instead.
    ok, why = _baseline_ok()
    if not ok:
        pytest.skip(why)
    from darkhosts.util_io import read_jsonl
    captures = read_jsonl(str(CAPTURES))
    grouped = collections.defaultdict(list)
    for c in captures:
        grouped[(c["ip"], c["port"])].append(c)
    hints = s2b.harvest_hints(grouped)
    stats = s2b.harvest_stats(hints)
    assert stats == {
        "targets_with_resource_metadata": 736,
        "distinct_urls": 484,
        "distinct_hostnames": 439,
        "path_suffixed_urls": 266,
    }
