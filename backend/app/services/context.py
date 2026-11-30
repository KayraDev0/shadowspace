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
from app.core.tier2 import AuthoritativeLocator, Tier2Limits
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
    # Always the real nameservers of the zone, at public addresses only. Nothing in the
    # settings can point Tier 2 at other servers.
    nameservers = AuthoritativeLocator(dns)
    tier2_limits = tier2_limits_from(settings)
    wordlist = str(settings.tier2_wordlist) if settings.tier2_wordlist else None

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
            nameservers=nameservers,
            tier2_limits=tier2_limits,
            tier2_wordlist=wordlist,
            tier2_require_verification=settings.tier2_require_verification,
        )

    try:
        yield context
    finally:
        await http.aclose()
        await inspect.aclose()


def tier2_limits_from(settings: Settings) -> Tier2Limits:
    return Tier2Limits(
        qps=settings.tier2_dns_qps,
        max_queries=settings.tier2_max_queries,
        time_budget_s=settings.tier2_time_budget_s,
        max_permutations=settings.tier2_max_permutations,
    )
