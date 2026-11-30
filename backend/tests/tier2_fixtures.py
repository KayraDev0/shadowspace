"""API + runner + local fake DNS, for the Tier 2 safety and flow tests."""

import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.axfr_collector import AxfrCollector
from app.collectors.base import BaseCollector, InvestigationContext
from app.collectors.dns_bruteforce_collector import DnsBruteforceCollector
from app.collectors.permutation_collector import PermutationCollector
from app.collectors.subdomain_dns_collector import SubdomainDnsCollector
from app.core.config import Settings
from app.core.http import HttpClient
from app.core.tier2 import Tier2Limits
from app.core.validation import DomainTarget
from app.main import create_app
from app.models import DomainVerification
from app.models.enums import VerificationMethod, VerificationStatus
from app.services.investigation_runner import InvestigationRunner, StopSignal
from app.services.verification import CHALLENGE_LABEL, VALUE_PREFIX, hash_token
from tests.fakedns import FakeDnsServer, FakeZone, StaticLocator, plain_zone, running, wildcard_zone
from tests.tier2_helpers import fake_context

Sessions = async_sessionmaker[AsyncSession]
TIER2 = {"dns_bruteforce", "axfr", "permutation"}


class InlineQueue:
    def __init__(self, runner: InvestigationRunner) -> None:
        self.runner = runner
        self.stops: list[uuid.UUID] = []

    async def enqueue(self, investigation_id: uuid.UUID) -> None:
        await self.runner.run(investigation_id)

    async def request_stop(self, investigation_id: uuid.UUID) -> None:
        self.stops.append(investigation_id)


@dataclass
class Tier2Env:
    sessions: Sessions
    open_ns: FakeDnsServer
    closed_ns: FakeDnsServer
    zones: list[FakeZone]
    http: HttpClient
    limits: Tier2Limits = field(default_factory=lambda: Tier2Limits(qps=20000.0))
    # TIER2_REQUIRE_VERIFICATION; most safety tests run with it on.
    require_verification: bool = True
    clients: list[httpx.AsyncClient] = field(default_factory=list)

    @property
    def plain(self) -> FakeZone:
        return self.zones[0]

    def context(self, target: DomainTarget, allowed_tier: int) -> InvestigationContext:
        ctx = fake_context(self.http, self.open_ns, [self.open_ns, self.closed_ns], target.fqdn)
        return replace(
            ctx,
            allowed_tier=allowed_tier,
            tier2_limits=self.limits,
            tier2_require_verification=self.require_verification,
        )

    def runner(
        self,
        collectors: list[BaseCollector] | None = None,
        stop_signal: StopSignal | None = None,
    ) -> InvestigationRunner:
        return InvestigationRunner(
            self.sessions,
            collectors or default_collectors(),
            self.context,
            stop_signal=stop_signal,
        )

    def client(self, runner: InvestigationRunner | None = None) -> httpx.AsyncClient:
        runner = runner or self.runner()
        app = create_app(Settings(tier2_require_verification=self.require_verification))
        app.state.sessions = self.sessions
        app.state.collectors = runner.collectors
        app.state.queue = InlineQueue(runner)
        app.state.nameservers = StaticLocator([self.open_ns, self.closed_ns])
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        )
        self.clients.append(client)
        return client

    def tier2_queries(self) -> list[tuple[str, str, str]]:
        """Queries no Tier 1 step would send: random probes, wordlist names, transfers."""
        return [
            q
            for server in (self.open_ns, self.closed_ns)
            for q in server.queries
            if q[2] == "AXFR"
            or q[1].startswith("ss2-")
            or ".ss2-" in q[1]
            or q[1] == "vpn.example.com"
        ]

    def publish(self, domain: str, token: str) -> None:
        zone = next(z for z in sorted(self.zones, key=lambda z: -len(z.origin)) if z.covers(domain))
        zone.add(f"{CHALLENGE_LABEL}.{domain}", "TXT", f"{VALUE_PREFIX}{token}")

    def unpublish(self, domain: str) -> None:
        for zone in self.zones:
            zone.remove(f"{CHALLENGE_LABEL}.{domain}", "TXT")

    async def verified(
        self, domain: str = "example.com", token: str = "t" * 43, **changes: Any
    ) -> DomainVerification:
        """A verified row, and the TXT record that keeps it valid."""
        now = datetime.now(UTC)
        values: dict[str, Any] = {
            "domain": domain,
            "token_hash": hash_token(token),
            "method": VerificationMethod.DNS_TXT,
            "status": VerificationStatus.VERIFIED,
            "created_at": now - timedelta(days=2),
            "verified_at": now - timedelta(days=1),
            "expires_at": now + timedelta(days=29),
            "verified_by": self.open_ns.nameserver.label,
        }
        values.update(changes)
        row = DomainVerification(**values)
        async with self.sessions() as session:
            session.add(row)
            await session.commit()
            await session.refresh(row)
        self.publish(domain, token)
        return row


def default_collectors() -> list[BaseCollector]:
    return [
        DnsBruteforceCollector(),
        AxfrCollector(),
        PermutationCollector(),
        SubdomainDnsCollector(),
    ]


@pytest.fixture
async def tier2_env(db_sessions: Sessions, http_client: HttpClient) -> AsyncIterator[Tier2Env]:
    zones = [plain_zone(), wildcard_zone()]
    open_ns = FakeDnsServer(zones, allow_axfr=True, name="ns1.example.com")
    closed_ns = FakeDnsServer(zones, allow_axfr=False, name="ns2.example.com")
    async with running(open_ns, closed_ns):
        env = Tier2Env(db_sessions, open_ns, closed_ns, zones, http_client)
        yield env
        for client in env.clients:
            await client.aclose()


Tier2EnvFactory = Callable[[], Tier2Env]
