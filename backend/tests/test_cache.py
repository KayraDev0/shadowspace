from arq.connections import ArqRedis
from redis.asyncio import Redis

from app.core.messages import message
from app.services.cache import KEY_PREFIX, RedisCache


async def test_round_trip_with_expiry(redis_client: ArqRedis) -> None:
    cache = RedisCache(redis_client, ttl_s=100)
    assert await cache.get("crtsh", "example.com") is None
    await cache.set("crtsh", "example.com", ["a.example.com"])
    assert await cache.get("crtsh", "example.com") == ["a.example.com"]
    assert await cache.get("crtsh", "example.org") is None
    assert await cache.get("otx", "example.com") is None
    assert 0 < await redis_client.ttl(f"{KEY_PREFIX}:crtsh:example.com") <= 100


async def test_zero_ttl_disables_writing(redis_client: ArqRedis) -> None:
    cache = RedisCache(redis_client, ttl_s=0)
    await cache.set("crtsh", "example.com", ["a.example.com"])
    assert await cache.get("crtsh", "example.com") is None


async def test_corrupt_entry_is_a_miss(redis_client: ArqRedis) -> None:
    await redis_client.set(f"{KEY_PREFIX}:crtsh:example.com", "{not json")
    assert await RedisCache(redis_client, ttl_s=100).get("crtsh", "example.com") is None


async def test_unreachable_redis_is_a_miss() -> None:
    client = Redis.from_url("redis://127.0.0.1:1/15", socket_connect_timeout=0.2)
    cache = RedisCache(client, ttl_s=100)
    await cache.set("crtsh", "example.com", [])
    assert await cache.get("crtsh", "example.com") is None
    await client.aclose()


def test_message_format() -> None:
    assert message("plain") == "plain"
    assert message("x", a="1|2\n3", b=4) == "x|a=1/2 3|b=4"
