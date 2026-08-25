"""RV30: the first hit on every tab, after a fresh restart, must return within
a stated budget - and the budget must be a test, not a number in a doc that
nobody re-checks.

The real analysis-db/census.sqlite (1.4GB, machine-local, gitignored - never
test data, per DASHBOARD.md's own testing section) was used to MEASURE the
numbers this story records in progress.txt, but the test below runs entirely
offline against a synthetic scale snapshot built the same way D36's
`_write_scale_snapshot` builds one, so it is reproducible in CI and on a
fresh clone with no `snapshots/` symlink and no loaded census.

Scale is 12,000 synthetic hosts (one snapshot) plus the small committed
fixture (a second run, for composition/overlap) - enough for an O(n) vs
O(n^2) regression to show up clearly against the budget below without making
the suite slow: load + serve + four cold hits completes in well under 20s.

Each route's own cache key is `(path, ...)`, so hitting /funnel first does
not warm /targets' entry - every route below gets a genuine first hit.
"""
import http.client
import json
import os
import string
import threading
import time

import pytest

from analysis import load, server

HERE = os.path.dirname(__file__)
FIXTURE_DIR = os.path.join(HERE, "fixtures", "analysis_snapshot")

_SCALE_N = 12000

# Measured on this fixture (not the real census - see module docstring):
# funnel 0.26s cold / 0.002s warm, targets 0.16s / 0.002s, runs 0.08s /
# 0.002s, drill 0.14s / 0.002s. A budget of 3s at this scale is >10x every
# measured cold time - generous enough not to flake under CI load, tight
# enough that an accidental O(n^2) (the shape RV27's claimable defect and
# this project's own RV01 row-expand defect both were) blows straight
# through it rather than sneaking under a loose budget.
_COLD_BUDGET_SECONDS = 3.0


def _label(i):
    letters = string.ascii_lowercase
    out = ""
    n = i
    while True:
        out = letters[n % 26] + out
        n //= 26
        if n == 0:
            break
        n -= 1
    return out


def _write_scale_snapshot(root, snapshot_id, n=_SCALE_N):
    snap_dir = os.path.join(root, snapshot_id)
    os.makedirs(snap_dir, exist_ok=True)
    states = ("MCP_OPEN", "MCP_AUTH_PROTECTED", "MCP_OPEN_UNCONFIRMED",
              "MCP_PRESENT_UNREACHED", "NOT_MCP_UNVERIFIED")
    seed_rows, state_rows, capture_lines = [], [], []
    for i in range(n):
        host = f"h{_label(i)}.example"
        target_id = f"{host}:443"
        mcp_state = states[i % len(states)]
        resolution_status = "ALIVE_MCP" if mcp_state != "NOT_MCP_UNVERIFIED" else "ALIVE_NOT_MCP"
        seed_rows.append({
            "target_id": target_id, "authority": host, "port": 443, "kind": "name",
            "connect_ips": ["203.0.113.1"], "paths": [], "aliases": [],
            "sources": [{"source": "shodan", "observed_at": "2026-07-15T00:00:00Z"}],
            "meta": {}, "ssl": None,
        })
        state_rows.append({
            "target_id": target_id, "host": host, "port": 443,
            "resolution_status": resolution_status, "evidence": {}, "dark_hosts": [],
            "liveness": "HTTP_OK", "mcp_state": mcp_state, "framework": None, "cors_scope": None,
            "oauth_resource_metadata": None, "oauth_implied_host": None, "oauth_implied_path": None,
            "modern_supported_versions": None, "protocol_version": "2025-11-25",
            "protocol_version_source": "initialize_reply", "protocol_version_offered": "2025-11-25",
        })
        capture_lines.append(json.dumps({
            "target_id": target_id, "ip": "203.0.113.1", "port": 443, "host": host,
            "path": "/mcp", "final_host": host, "final_path": "/mcp", "method": "MODERN",
            "layer_reached": "http", "http_status": 200, "tier": "high", "error": None,
            "cert_valid": True, "observed_at": "2026-08-01T00:00:00+00:00",
            "dns": {"status": "A", "a": [], "aaaa": [], "cname_chain": []},
            "body_snippet": "", "headers": {},
        }))
    with open(os.path.join(snap_dir, "MANIFEST.json"), "w") as f:
        json.dump({
            "code_commit": "deadbeef" + "0" * 32,
            "seed": {"sources": ["shodan"], "source_counts": {"shodan": n}, "targets": n},
            "snapshot": snapshot_id, "stages_run": [1, 2, 3, 4], "taken_at": "2026-08-01",
            "why": "RV30 cold-budget fixture - synthetic, letters-only hostnames.",
        }, f)
    with open(os.path.join(snap_dir, "01_seed.json"), "w") as f:
        json.dump(seed_rows, f)
    with open(os.path.join(snap_dir, "03_state.json"), "w") as f:
        json.dump(state_rows, f)
    with open(os.path.join(snap_dir, "04_verdicts.json"), "w") as f:
        json.dump([], f)
    with open(os.path.join(snap_dir, "02_captures.jsonl"), "w") as f:
        f.write("\n".join(capture_lines) + "\n")
    return snap_dir


@pytest.fixture(scope="module")
def budget_server(tmp_path_factory):
    root = tmp_path_factory.mktemp("rv30-scale")
    snap_dir = _write_scale_snapshot(str(root), "2026-08-20-rv30-scale")
    db_path = str(root / "census.sqlite")
    load.load_snapshot(snap_dir, db_path)
    load.load_snapshot(FIXTURE_DIR, db_path)  # a second run - composition/overlap paths too
    srv = server.make_server(port=0, db_path=db_path, snapshots_root="/nonexistent-for-tests")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _timed_get(srv, path):
    conn = http.client.HTTPConnection(*srv.server_address)
    try:
        start = time.monotonic()
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        elapsed = time.monotonic() - start
        return resp.status, elapsed, body
    finally:
        conn.close()


@pytest.mark.parametrize("route", ["/funnel", "/targets", "/runs", "/drill"])
def test_first_hit_after_restart_meets_the_cold_budget_and_the_warm_hit_agrees(budget_server, route):
    # Every route below is hit for the first time ever on this server
    # instance - its page-cache key has never been stored, so this is a
    # genuine cold render, not a render-cache hit dressed up as one.
    cold_status, cold_elapsed, cold_body = _timed_get(budget_server, route)
    assert cold_status == 200
    assert cold_elapsed < _COLD_BUDGET_SECONDS, (
        f"{route} took {cold_elapsed:.2f}s cold against a {_SCALE_N:,}-row synthetic "
        f"census - budget is {_COLD_BUDGET_SECONDS}s"
    )

    # AC2: caching must not be what makes the cold path pass - the assertion
    # above already exercised the true render with no cache involved. This
    # asserts the warm path a browser would actually see next is not just
    # fast, it renders byte-identical content to what cold rendered.
    warm_status, warm_elapsed, warm_body = _timed_get(budget_server, route)
    assert warm_status == 200
    assert warm_body == cold_body
    assert warm_elapsed < _COLD_BUDGET_SECONDS
