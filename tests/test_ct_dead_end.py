"""T23: Certificate Transparency is a measured dead end for the PaaS tier -
this test guards the DO-NOT-BUILD constraint (no general PaaS CT pipeline,
no certificate_identity reference, no infix %mcp% attempt) and exercises the
two narrow queries that do pay.
"""
import pathlib
import re

from darkhosts import adapters

PACKAGE_DIR = pathlib.Path(__file__).resolve().parent.parent / "darkhosts"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "t23_reference"


def test_no_certificate_identity_table_referenced():
    # crt.sh's certificate_identity table is retired (superseded by an FTS
    # index) - any SQL/query referencing it would fail outright.
    for path in PACKAGE_DIR.rglob("*.py"):
        assert "certificate_identity" not in path.read_text(), path


def test_only_the_two_permitted_ct_queries_exist_beyond_the_historical_one():
    # adapters.py may define exactly three crt.sh-related query constants/
    # functions: the historical (never re-issued) CRTSH_QUERY, and the two
    # T23 permits. A future PR adding a fourth is exactly the "general PaaS
    # CT pipeline" this story forbids, and this assertion fails review on it.
    src = (PACKAGE_DIR / "adapters.py").read_text()
    query_constants = set(re.findall(r"^([A-Z_]+_QUERY)\s*=", src, re.M))
    # REGISTRY_QUERY, (T24) CENSYS_QUERY and CENSYS_WEB_QUERY are not CT queries
    # at all - they are caught by the same regex and whitelisted here, so the
    # assertion keeps its teeth: any UNKNOWN new query constant still fails
    # review. CENSYS_WEB_QUERY is CENSYS_QUERY re-rooted at the `web.` dataset;
    # it reads names out of Censys's own HTTP scan, never out of CT.
    # REGISTRY_SCRAPE_QUERY likewise: it names the offline registry-survey tool
    # that produced a seed file, not any query issued from here.
    assert query_constants == {"CRTSH_QUERY", "FLYDEV_CLUSTER_QUERY", "PAGES_DEV_QUERY",
                               "REGISTRY_QUERY", "REGISTRY_SCRAPE_QUERY",
                               "CENSYS_QUERY", "CENSYS_WEB_QUERY"}

    def_names = set(re.findall(r"^def (\w+)\(", src, re.M))
    ct_related = {n for n in def_names if "crtsh" in n or "flydev" in n or "pages_dev" in n or n == "_ct_names"}
    assert ct_related == {"crtsh_domains", "_ct_names", "flydev_mcp_cluster", "pages_dev_mcp"}


def test_no_infix_paas_suffix_query_beyond_pages_dev():
    # An infix %mcp% pattern is only ever paired with .pages.dev (the one
    # PaaS suffix where CT is even visible) - never with any other
    # PAAS_SUFFIXES entry, which would be exactly the impossible/void scan
    # T23 forbids building.
    src = (PACKAGE_DIR / "adapters.py").read_text()
    for suffix in adapters.PAAS_SUFFIXES:
        if suffix == ".pages.dev":
            continue
        bare = suffix.lstrip(".")
        assert f"%mcp%{bare}" not in src.replace("%25", "%")


def test_flydev_cluster_parses_exact_measured_count_and_filters_decoys():
    targets = adapters.flydev_mcp_cluster(str(FIXTURES / "flydev_cluster.json"))
    assert len(targets) == 266
    assert all(t["authority"].endswith(".fly.dev") for t in targets)
    assert all(re.match(r"^svc\.mcp-[0-9a-f-]+\.fly\.dev$", t["authority"]) for t in targets)
    assert not any("unrelated-app" in t["authority"] for t in targets)
    assert not any(t["authority"] == "svc.other-00000001-a1b2-c3d4.fly.dev" for t in targets)
    assert all(t["meta"]["paas_suffix"] == "fly.dev" for t in targets)
    assert all(t["meta"]["ct_sample_bound"] == adapters.FLYDEV_CLUSTER_SAMPLE_NOTE for t in targets)
    assert "60,000-cert sample of >=200,000" in adapters.FLYDEV_CLUSTER_SAMPLE_NOTE


def test_pages_dev_parses_exact_measured_count_and_filters_decoy():
    targets = adapters.pages_dev_mcp(str(FIXTURES / "pages_dev.json"))
    assert len(targets) == 44
    assert all("mcp" in t["authority"] and t["authority"].endswith(".pages.dev") for t in targets)
    assert not any(t["authority"] == "unrelated-project.pages.dev" for t in targets)
    assert all(t["meta"]["paas_suffix"] == "pages.dev" for t in targets)


def test_both_adapters_registered_and_committed_fixture_matches_generator():
    assert adapters.ADAPTERS["flydev_mcp_cluster"] is adapters.flydev_mcp_cluster
    assert adapters.ADAPTERS["pages_dev_mcp"] is adapters.pages_dev_mcp

    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "t23_generate_ct_fixtures", str(FIXTURES / "generate_ct_fixtures.py"))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)

    import json

    with open(FIXTURES / "flydev_cluster.json") as f:
        assert json.load(f) == gen.flydev_cluster_rows()
    with open(FIXTURES / "pages_dev.json") as f:
        assert json.load(f) == gen.pages_dev_rows()
