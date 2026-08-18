import ast
import os

import analysis.classify as classify_module
from analysis.classify import domain_class, hosting_class, paas_zone

HERE = os.path.dirname(__file__)


def test_no_hardcoded_absent_zone_set():
    # Absence must be derived from whatever snapshots are loaded, never a
    # fixed zone list baked into this module.
    assert not hasattr(classify_module, "ABSENT_FROM_SEED_ZONES")


def test_ip_literal():
    assert domain_class("203.0.113.10") == "IP_LITERAL"


def test_dynamic_dns():
    assert domain_class("myhost.duckdns.org") == "DYNAMIC_DNS"


def test_normalises_case_and_trailing_dot():
    assert domain_class("MYHOST.DUCKDNS.ORG.") == "DYNAMIC_DNS"


def test_paas_tenant_via_adapters_suffix():
    assert domain_class("tenant.vercel.app") == "PAAS_TENANT"


def test_paas_tenant_via_vendored_extra_suffix():
    assert domain_class("tenant.zeabur.app") == "PAAS_TENANT"


def test_provider_rdns():
    assert domain_class("ec2-1-2-3-4.compute.amazonaws.com") == "PROVIDER_RDNS"


def test_custom_domain_fallback():
    assert domain_class("my-mcp-server.example.com") == "CUSTOM_DOMAIN"


def test_hosting_paas():
    assert hosting_class("Vercel Inc.", None) == "PAAS"


def test_hosting_hyperscaler():
    assert hosting_class("Amazon.com, Inc.", None) == "HYPERSCALER"


def test_hosting_vps():
    assert hosting_class("Hetzner Online GmbH", None) == "VPS"


def test_hosting_isp_selfhost_when_no_pattern_matches():
    assert hosting_class("Some Regional ISP", None) == "ISP_SELFHOST"


def test_hosting_not_computable_when_org_and_isp_both_empty():
    assert hosting_class(None, None) is None
    assert hosting_class("", "") is None


def test_paas_zone_matches_the_tenant_platform():
    assert paas_zone("tenant.vercel.app") == "vercel.app"
    assert paas_zone("tenant.zeabur.app") == "zeabur.app"


def test_paas_zone_none_when_not_a_paas_tenant():
    assert paas_zone("my-mcp-server.example.com") is None


def test_paas_zone_longest_suffix_wins_for_railway_tenant():
    # up.railway.app (Railway's real tenant pattern, in adapters.PAAS_SUFFIXES)
    # must win over the bare railway.app apex (a vendored extra suffix here).
    assert paas_zone("myservice.up.railway.app") == "up.railway.app"
    assert domain_class("myservice.up.railway.app") == "PAAS_TENANT"


def test_classify_opens_no_path_outside_the_repo():
    # hosting.py's defect was exactly this: a literal open() of a path under
    # /data/dev/air. Every string literal in classify.py must not look like
    # an absolute path outside this repository.
    path = os.path.join(HERE, "..", "analysis", "classify.py")
    repo_root = os.path.abspath(os.path.join(HERE, ".."))
    with open(path) as f:
        tree = ast.parse(f.read(), filename=path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not (node.value.startswith("/") and not node.value.startswith(repo_root)), (
                f"classify.py contains an absolute path literal outside the repo: {node.value!r}"
            )
    # And no open()/file-reading calls exist in the module at all.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("open",), "classify.py must not read any file"
