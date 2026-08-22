import asyncio

import pytest

from darkhosts import config, util_net
from darkhosts.util_net import TokenBucket, retry_with_backoff


def test_retry_succeeds_after_two_failures():
    calls = {"n": 0}
    sleeps = []

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise ValueError("not yet")
        return "ok"

    result = retry_with_backoff(flaky, sleep=sleeps.append)

    assert result == "ok"
    assert calls["n"] == 3
    assert len(sleeps) == 2  # slept between attempt 1->2 and 2->3, not after success


def test_retry_raises_after_retry_max_attempts():
    calls = {"n": 0}

    def always_fails():
        calls["n"] += 1
        raise ValueError("nope")

    with pytest.raises(ValueError):
        retry_with_backoff(always_fails, retries=config.RETRY_MAX, sleep=lambda s: None)

    assert calls["n"] == config.RETRY_MAX


def test_token_bucket_spaces_out_acquisitions_on_fake_clock():
    clock = {"t": 0.0}
    slept = []

    def fake_time():
        return clock["t"]

    async def fake_sleep(seconds):
        slept.append(seconds)
        clock["t"] += seconds

    async def run():
        bucket = TokenBucket(rate_per_sec=2, time_fn=fake_time, sleep_fn=fake_sleep)
        async with bucket:
            pass
        async with bucket:
            pass
        async with bucket:
            pass

    asyncio.run(run())

    # rate=2/sec => min interval 0.5s; first acquire is free, next two must wait
    assert len(slept) == 2
    assert all(s == pytest.approx(0.5) for s in slept)


# ---- resolver pinning + the NXDOMAIN floor -----------------------------

def test_make_resolver_pins_the_configured_nameservers():
    """A bare Resolver() reads /etc/resolv.conf, so the census silently
    inherited whatever the machine's network supplied and nothing recorded
    which nameserver answered.
    """
    assert util_net.make_resolver().nameservers == list(config.DNS_NAMESERVERS)


def test_make_resolver_falls_back_to_the_system_when_unset(monkeypatch):
    monkeypatch.setattr(config, "DNS_NAMESERVERS", [])
    # Whatever resolv.conf says - the point is only that we did not override it
    # with an empty list, which would leave the resolver with nowhere to ask.
    assert util_net.make_resolver().nameservers


def test_no_nxdomain_over_a_large_sample_warns(caplog):
    """The failure this guards is silent: a resolver that synthesises answers
    empties the dark lane, and a run that found nothing looks exactly like a
    clean census. Nothing else in the output tells them apart.
    """
    with caplog.at_level("WARNING"):
        counts = util_net.warn_if_no_nxdomain(["OK"] * config.NXDOMAIN_FLOOR_SAMPLE)
    assert counts == {"resolved": config.NXDOMAIN_FLOOR_SAMPLE, "nxdomain": 0}
    assert "0 NXDOMAIN" in caplog.text


def test_one_nxdomain_is_enough_to_stay_quiet(caplog):
    statuses = ["OK"] * config.NXDOMAIN_FLOOR_SAMPLE + ["NXDOMAIN"]
    with caplog.at_level("WARNING"):
        counts = util_net.warn_if_no_nxdomain(statuses)
    assert counts["nxdomain"] == 1
    assert "0 NXDOMAIN" not in caplog.text


def test_small_all_live_sample_does_not_warn(caplog):
    """A handful of live names is a legitimate run, not evidence about DNS."""
    with caplog.at_level("WARNING"):
        util_net.warn_if_no_nxdomain(["OK"] * (config.NXDOMAIN_FLOOR_SAMPLE - 1))
    assert "0 NXDOMAIN" not in caplog.text


def test_the_floor_check_never_raises_and_accepts_a_generator():
    # Callers pass a generator over frozen captures; consuming it twice or
    # blowing up mid-census would cost more than the blindness it guards.
    assert util_net.warn_if_no_nxdomain(s for s in ["OK", "NXDOMAIN", None])["nxdomain"] == 1
