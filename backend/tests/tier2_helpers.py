"""Builds Tier 2 contexts against the local fake DNS servers (tests/fakedns.py)."""

import asyncio
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

from app.collectors.base import InvestigationContext
from app.core.dns import DnsClient
from app.core.http import HttpClient
from app.core.tier2 import Tier2Budget, Tier2Dns, Tier2Limits, Tier2Session
from app.core.tiers import Tier2Grant
from app.core.validation import validate_domain
from app.core.wordlists import bruteforce_wordlist, permutation_words
from tests.fakedns import FakeDnsServer, StaticLocator, resolver_for
from tests.fakes import FakeWhois


def grant(domain: str = "example.com", **changes: Any) -> Tier2Grant:
    now = datetime.now(UTC)
    base = Tier2Grant(
        verification_id=uuid.uuid4(),
        domain=domain,
        verified_at=now - timedelta(days=1),
        expires_at=now + timedelta(days=29),
        checked_at=now,
        verified_by="ns1.example.com (127.0.0.1)",
        consent_at=now,
    )
    return replace(base, **changes)


def fake_context(
    http: HttpClient,
    resolver_server: FakeDnsServer,
    servers: list[FakeDnsServer],
    domain: str = "example.com",
    **kwargs: Any,
) -> InvestigationContext:
    return InvestigationContext(
        target=validate_domain(domain),
        http=http,
        dns=DnsClient(resolver_for(resolver_server), retries=0, concurrency=10),
        whois=FakeWhois().client,
        allowed_tier=2,
        nameservers=StaticLocator(servers),
        **kwargs,
    )


def with_session(
    ctx: InvestigationContext,
    limits: Tier2Limits | None = None,
    tier2_grant: Tier2Grant | None = None,
    stop: asyncio.Event | None = None,
) -> InvestigationContext:
    if stop is not None:
        ctx = replace(ctx, stop=stop)
    budget = Tier2Budget(limits or Tier2Limits(qps=20000.0), ctx.stop)
    assert ctx.nameservers is not None
    session = Tier2Session(
        grant=tier2_grant or grant(ctx.target.fqdn),
        budget=budget,
        dns=Tier2Dns(ctx.dns, budget),
        locator=ctx.nameservers,
        wordlist=bruteforce_wordlist(None),
        permutation_words=permutation_words(),
    )
    return replace(ctx, tier2=session)
