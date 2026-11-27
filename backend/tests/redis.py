"""Redis fixtures. Cleanup uses FLUSHDB, so only the dedicated test database is accepted."""

from collections.abc import AsyncIterator
from urllib.parse import urlsplit

import pytest
from arq.connections import ArqRedis

from app.core.config import get_settings
from app.services.queue import create_redis

TEST_DB = "15"


def unsafe_reason(test_url: str, main_url: str) -> str | None:
    """Why `test_url` must not be flushed, or None if it is safe."""

    def identity(url: str) -> tuple[str, int, str]:
        parts = urlsplit(url)
        host = parts.hostname or ""
        host = "127.0.0.1" if host in {"localhost", "::1"} else host
        return host, parts.port or 6379, parts.path.strip("/") or "0"

    # A `?db=` query overrides the path in redis-py, so it would bypass these checks.
    if urlsplit(test_url).query or urlsplit(main_url).query:
        return "Redis URLs must not have a query string in tests"
    if identity(test_url) == identity(main_url):
        return "TEST_REDIS_URL must differ from REDIS_URL"
    if identity(test_url)[2] != TEST_DB:
        return f"TEST_REDIS_URL must use database {TEST_DB}"
    return None


@pytest.fixture
async def redis_client() -> AsyncIterator[ArqRedis]:
    settings = get_settings()
    reason = unsafe_reason(settings.test_redis_url, settings.redis_url)
    if reason:
        pytest.fail(f"refusing to run: {reason}")
    client = create_redis(settings.test_redis_url)
    await client.flushdb()
    try:
        yield client
        await client.flushdb()
    finally:
        await client.aclose()
