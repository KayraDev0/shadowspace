"""Builds the shared network clients and the per-investigation context."""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from redis.asyncio import Redis

from app.collectors.base import InvestigationContext
from app.core.config import Settings
from app.core.dns import DnsClient, build_resolver
from app.core.gate import AddressGate
from app.core.http import HttpClient, InspectionClient
from app.core.netguard import system_resolve
from app.core.validation import DomainTarget
from app.core.whois import WhoisClient
from app.services.cache import RedisCache

ContextFactory = Callable[[DomainTarget, int], InvestigationContext]


@asynccontextmanager
async def context_factory(settings: Settings, redis: Redis) -> AsyncIterator[ContextFactory]:
    """One HTTP client, DNS client and WHOIS client for the whole process."""
    http = HttpClient(settings)
    # One gate for the whole process: the per-address limit holds across investigations.
    gate = AddressGate()
    inspect = InspectionClient(settings, gate)
    dns = DnsClient(
        build_resolver(settings),
        retries=settings.dns_retries,
        concurrency=settings.dns_concurrency,
    )
    whois = WhoisClient(timeout_s=settings.whois_timeout_s)
    cache = RedisCache(redis, settings.subdomain_cache_ttl_s)

    def context(target: DomainTarget, allowed_tier: int) -> InvestigationContext:
        return InvestigationContext(
            target=target,
            http=http,
            dns=dns,
            whois=whois,
            allowed_tier=allowed_tier,
            cache=cache,
            subdomain_max=settings.subdomain_max,
            inspect=inspect,
            gate=gate,
            target_resolve=system_resolve,
            host_limit=settings.http_host_limit,
        )

    try:
        yield context
    finally:
        await http.aclose()
        await inspect.aclose()
