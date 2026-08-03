import asyncio

import pytest

from darkhosts import config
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
