"""Per-domain cache of subdomain source results, so repeated scans spare the sources."""

import json
from typing import Protocol

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

log = structlog.get_logger()

KEY_PREFIX = "shadowspace:subcache"


class SubdomainCache(Protocol):
    async def get(self, source: str, domain: str) -> list[str] | None: ...
    async def set(self, source: str, domain: str, names: list[str]) -> None: ...


class NullCache:
    async def get(self, source: str, domain: str) -> list[str] | None:
        return None

    async def set(self, source: str, domain: str, names: list[str]) -> None:
        return None


class RedisCache:
    """A cache problem is never a collector problem: failures count as a miss."""

    def __init__(self, redis: Redis, ttl_s: int) -> None:
        self._redis = redis
        self._ttl_s = ttl_s

    async def get(self, source: str, domain: str) -> list[str] | None:
        try:
            stored = await self._redis.get(self._key(source, domain))
            names = None if stored is None else json.loads(stored)
        except (RedisError, OSError, ValueError):
            log.warning("subdomain_cache_read_failed", source=source)
            return None
        if isinstance(names, list) and all(isinstance(name, str) for name in names):
            return names
        return None

    async def set(self, source: str, domain: str, names: list[str]) -> None:
        if self._ttl_s <= 0:
            return
        try:
            await self._redis.set(self._key(source, domain), json.dumps(names), ex=self._ttl_s)
        except (RedisError, OSError):
            log.warning("subdomain_cache_write_failed", source=source)

    @staticmethod
    def _key(source: str, domain: str) -> str:
        return f"{KEY_PREFIX}:{source}:{domain}"
