from app.core.ratelimit import TokenBucket


async def test_bucket_waits_once_the_burst_is_spent() -> None:
    now = 0.0
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        nonlocal now
        waits.append(seconds)
        now += seconds

    bucket = TokenBucket(rate_per_s=2, capacity=3, clock=lambda: now, sleep=sleep)
    for _ in range(5):
        await bucket.acquire()
    assert waits == [0.5, 0.5]
