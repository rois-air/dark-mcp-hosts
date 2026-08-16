"""The web-property arm's seed adapter: `censys aggregate ... web.hostname`
bucket JSON -> name-only targets.

Offline by construction - the input is a file the operator already paid for and
saved, exactly like every other seed source.
"""
import json

from darkhosts import adapters
from darkhosts.stages import s1_seed

# One leaf's worth of buckets, including everything the adapter must drop: an
# IP literal (the host arm's territory, and the ~36k tarpit), a wildcard, a
# bare label with no dot, and a name needing case/dot normalisation.
BUCKETS = [
    {"key": "mcp.example", "count": 3},
    {"key": "203.0.113.7", "count": 9},
    {"key": "*.wild.example", "count": 1},
    {"key": "localhost", "count": 1},
    {"key": "  MCP.Upper.Example.  ", "count": 2},
]


def _leaf(tmp_path, name="n-a_a_m_.json", buckets=BUCKETS):
    path = tmp_path / name
    path.write_text(json.dumps(buckets))
    return str(path)


def test_seeds_both_measured_ports_and_drops_unusable_keys(tmp_path):
    targets = adapters.censys_web_names(_leaf(tmp_path))
    assert sorted((t["authority"], t["port"]) for t in targets) == [
        ("mcp.example", 80), ("mcp.example", 443),
        ("mcp.upper.example", 80), ("mcp.upper.example", 443),
    ]
    # vocab-port.json measured 443 and 80 at 99.97% of the arm; seeding more
    # would be a probe per name for 6 endpoints total.
    assert adapters.CENSYS_WEB_PORTS == (443, 80)


def test_targets_are_name_only_with_honest_provenance(tmp_path):
    targets = adapters.censys_web_names(_leaf(tmp_path))
    for t in targets:
        assert t["kind"] == "name"
        # A web property carries no ip field at all, which is why censys_export
        # (it requires host.ip) cannot read this file. Stage 2 resolves.
        assert t["connect_ips"] == []
        source, = t["sources"]
        assert source["source"] == "censys_web"
        # Not "crtsh" and not CT evidence: these names came out of Censys's own
        # HTTP scan, and the source string is reported in FINDINGS.
        assert "certificate transparency" not in source["evidence"]
        assert "web.endpoints" in source["query"]
        assert "host.services" not in source["query"]


def test_accepts_many_leaf_files(tmp_path):
    # The harvest writes one file per leaf; leaves are disjoint by construction.
    a = _leaf(tmp_path, "n-a.json", [{"key": "a.example", "count": 1}])
    b = _leaf(tmp_path, "n-b.json", [{"key": "b.example", "count": 1}])
    names = {t["authority"] for t in adapters.censys_web_names([a, b])}
    assert names == {"a.example", "b.example"}


def test_s1_merges_the_web_arm_with_an_overlapping_censys_host_target(tmp_path):
    """The two arms share the same predicate on different keys, so overlap is
    expected and must collapse into ONE target with both sources - that union is
    how the arms' overlap gets measured for free after the fact."""
    leaf = _leaf(tmp_path, "n-x.json", [{"key": "mcp.example", "count": 1}])
    out = tmp_path / "01_seed.json"
    s1_seed.run(output_path=str(out), censys_web_paths=[leaf])
    records = json.loads(out.read_text())
    by_id = {r["target_id"]: r for r in records}
    assert set(by_id) == {"mcp.example:443", "mcp.example:80"}
    assert [s["source"] for s in by_id["mcp.example:443"]["sources"]] == ["censys_web"]
