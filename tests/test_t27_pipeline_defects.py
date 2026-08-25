"""Three pipeline defects reported by the registry-scrape arm.

Offline: no live call, no clock dependence beyond RdapCache's own timestamps.
"""
import asyncio

import pytest

from darkhosts import rdap
from darkhosts.adapters import AWS_GENERIC_SUFFIXES, _CLOUD_PTR_SUFFIXES
from darkhosts.rdap_cache import RdapCache
from darkhosts.stages import s4_takeover
from darkhosts.stages.s4_takeover import is_claim
from tests.test_degate import BOOTSTRAP, CONTACT, FakeClient, FakeResponse


# --- defect 1: the seed blanket-dropped every .amazonaws.com name ------------

def test_seed_keeps_per_tenant_aws_names():
    """execute-api / s3 labels are the DEPLOYER's identifier, so they are
    takeover candidates. A blanket .amazonaws.com drop hid them from stage 4.
    """
    for name in ("abc123.execute-api.us-east-1.amazonaws.com",
                 "some-bucket.s3.amazonaws.com",
                 "x.s3.eu-west-1.amazonaws.com"):
        assert not name.endswith(_CLOUD_PTR_SUFFIXES), name


def test_seed_still_drops_generic_aws_ptr_names():
    for name in ("ec2-13-127-242-200.ap-south-1.compute.amazonaws.com",
                 "ec2-1-2-3-4.compute-1.amazonaws.com",
                 "x.elb.amazonaws.com"):
        assert name.endswith(_CLOUD_PTR_SUFFIXES), name


def test_seed_and_takeover_share_one_aws_suffix_list():
    """The two lists drifted once: the seed list cited the stage-4 one in its
    own docstring while being strictly broader. Import, don't restate.
    """
    for suffix in AWS_GENERIC_SUFFIXES:
        assert suffix in _CLOUD_PTR_SUFFIXES
        assert suffix in s4_takeover._PROVIDER_GENERIC_SUFFIXES
    # .compute.amazonaws.com.cn ends in .cn, so match the label, not the tail
    seed_aws = [s for s in _CLOUD_PTR_SUFFIXES if "amazonaws" in s]
    assert set(seed_aws) == set(AWS_GENERIC_SUFFIXES)


# --- defect 2: one domain, one question, per run -----------------------------

def test_one_domain_is_asked_once_per_run_not_once_per_dark_name(tmp_path):
    """The wishpool.app case: 125 dark names, one registrable domain. Asserted
    on outbound requests, because that is the thing that was wrong -- the
    throttle paced those 125 identical calls but never deduplicated them.
    """
    cache = RdapCache(str(tmp_path / "c.json"))
    client = FakeClient({"https://rdap.example-registry.com/domain/wishpool.com":
                         FakeResponse(200, content=b"{}")})
    for _ in range(125):
        got = asyncio.run(rdap.lookup("wishpool.com", client, CONTACT,
                                      bootstrap=BOOTSTRAP, cache=cache,
                                      max_age_days=0))
        assert got == rdap.REGISTERED
    assert client.calls == ["https://rdap.example-registry.com/domain/wishpool.com"]


def test_a_previous_runs_answer_is_still_re_asked_for_a_dark_name(tmp_path):
    """In-run dedup must not decay into "trust yesterday". A seeded entry is
    not an entry this run asked for, so max_age_days=0 still goes to the wire.
    """
    cache = RdapCache(str(tmp_path / "c.json"))
    cache.put("wishpool.com", rdap.REGISTERED)           # as if from yesterday
    client = FakeClient({"https://rdap.example-registry.com/domain/wishpool.com":
                         FakeResponse(404)})
    got = asyncio.run(rdap.lookup("wishpool.com", client, CONTACT,
                                  bootstrap=BOOTSTRAP, cache=cache,
                                  max_age_days=0))
    assert got == rdap.UNREGISTERED                      # the flip is seen
    assert len(client.calls) == 1


def test_cache_still_refuses_a_previous_runs_answer(tmp_path):
    """In-run dedup must not decay into "trust yesterday": a new process
    reading the same file back still misses at max_age_days=0.
    """
    path = str(tmp_path / "c.json")
    first = RdapCache(path)
    first.put("wishpool.app", "REGISTERED")
    first.save()

    later = RdapCache(path)                              # next run, same file
    assert later.get("wishpool.app", 0) is None
    assert later.get("wishpool.app") == "REGISTERED"     # normal TTL unaffected


def test_cli_wires_the_cache_into_stage_four():
    """s4 ran cache-less in every pipeline invocation; only watch.py passed one."""
    import inspect

    from darkhosts import cli

    src = inspect.getsource(cli._run_stage)
    assert "cache=rdap_cache" in src
    assert "rdap_cache.save()" in src
    assert "rdap_cache" in inspect.signature(cli._run_stage).parameters


# --- defect 3: a public suffix is not a registrable domain -------------------

@pytest.mark.parametrize("host", ["gone.workers.dev", "dead.fly.dev", "x.ts.net"])
def test_public_suffix_is_never_sent_to_rdap(host, monkeypatch):
    """_registrable_domain is a last-two-labels heuristic, not a PSL, so
    foo.workers.dev reduces to workers.dev. One UNREGISTERED answer there would
    report an entire platform as buyable.
    """
    async def _boom(domain, *a, **kw):
        raise AssertionError("RDAP asked about a public suffix: " + domain)

    monkeypatch.setattr(rdap, "lookup", _boom)
    _verdict, status = asyncio.run(s4_takeover._build_verdict_for_host(
        host, {"cname_chain": []}, "NO_DNS", None, "t@example.org",
        None, {"services": []}))
    assert status == rdap.NOT_APPLICABLE


def test_a_real_registrable_domain_is_still_asked(monkeypatch):
    """The skip must be narrow: an ordinary dark domain still goes to RDAP."""
    asked = []

    async def _fake(domain, *a, **kw):
        asked.append(domain)
        return rdap.UNREGISTERED

    monkeypatch.setattr(rdap, "lookup", _fake)
    verdict, status = asyncio.run(s4_takeover._build_verdict_for_host(
        "mcp.abandoned-example.com", {"cname_chain": []}, "NO_DNS", None,
        "t@example.org", None, {"services": []}))
    assert asked == ["abandoned-example.com"]
    assert status == rdap.UNREGISTERED
    assert is_claim(verdict) is True
