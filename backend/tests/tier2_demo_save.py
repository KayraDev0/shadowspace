"""`make tier2-demo SAVE=1`: a whole Tier 2 scan written to the development database.

Everything here runs against two fake nameservers on 127.0.0.1; nothing leaves the machine.
The demo domain uses the reserved `.test` suffix, which the API and input validation reject,
so these scans can only be written by this script, through the service layer. Rows are
marked `is_demo` and `make tier2-demo-clean` removes them (Tier 2 audit rows are append-only
by design and stay). Lives under tests/ so it is never part of the Docker image.
"""

import contextlib
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.axfr_collector import AxfrCollector
from app.collectors.base import BaseCollector, InvestigationContext
from app.collectors.dns_bruteforce_collector import DnsBruteforceCollector
from app.collectors.dns_collector import DnsCollector
from app.collectors.email_collector import EmailCollector
from app.collectors.permutation_collector import PermutationCollector
from app.collectors.subdomain_dns_collector import SubdomainDnsCollector
from app.core.dns import DnsClient
from app.core.http import HttpClient
from app.core.tier2 import Tier2Limits
from app.core.tiers import Tier
from app.core.validation import DomainTarget
from app.models import DomainVerification, Investigation
from app.models.enums import InvestigationStatus, VerificationMethod, VerificationStatus
from app.services import investigation_runner, tier2_audit
from app.services.investigation_runner import (
    InvestigationRunner,
    StopSignal,
    initial_collector_status,
)
from app.services.registry import for_tier
from app.services.verification import CHALLENGE_LABEL, hash_token, new_token, record_value
from tests.fakedns import FakeDnsServer, FakeZone, StaticLocator, resolver_for, running
from tests.fakes import FakeWhois

DEMO_DOMAIN = "demo.shadowspace.test"
DEMO_TARGET = DomainTarget(fqdn=DEMO_DOMAIN, registrable_domain="shadowspace.test", suffix="test")
Sessions = async_sessionmaker[AsyncSession]


def demo_zones() -> list[FakeZone]:
    """The demo zone, plus delegated zones that its zone transfer does not list."""
    zone = FakeZone(DEMO_DOMAIN)
    for name, address in {
        "": "192.0.2.1",
        "www": "192.0.2.1",
        "mail": "192.0.2.2",
        "dev": "192.0.2.3",
        "vpn": "192.0.2.4",
        "staging": "192.0.2.5",
        "admin": "192.0.2.6",
        "portal": "192.0.2.7",
        # Only in the zone: found by the zone transfer, not by the wordlist.
        "ss-internal-7": "192.0.2.77",
        "ss-backup-db": "192.0.2.78",
        "ns1": "192.0.2.53",
        "ns2": "192.0.2.54",
    }.items():
        zone.add(f"{name}.{DEMO_DOMAIN}" if name else DEMO_DOMAIN, "A", address)
    zone.add(f"blog.{DEMO_DOMAIN}", "CNAME", f"www.{DEMO_DOMAIN}.")
    zone.add(DEMO_DOMAIN, "NS", f"ns1.{DEMO_DOMAIN}.")
    zone.add(DEMO_DOMAIN, "NS", f"ns2.{DEMO_DOMAIN}.")
    zone.add(DEMO_DOMAIN, "MX", f"10 mail.{DEMO_DOMAIN}.")
    zone.add(DEMO_DOMAIN, "TXT", "v=spf1 mx -all")
    zone.add(f"_dmarc.{DEMO_DOMAIN}", "TXT", "v=DMARC1; p=none")

    zone.add(f"api.{DEMO_DOMAIN}", "A", "192.0.2.20")
    # Delegated zones the zone transfer does not list: only the permutation step finds them
    # (`<label>-<word>` from names found earlier).
    delegated = []
    for label, address in (("admin-1", "192.0.2.21"), ("vpn-10", "192.0.2.22")):
        child = FakeZone(f"{label}.{DEMO_DOMAIN}")
        child.add(f"{label}.{DEMO_DOMAIN}", "A", address)
        delegated.append(child)
    # The registrable domain: the DNS step and the wildcard check also ask about it.
    parent = FakeZone(DEMO_TARGET.registrable_domain)
    parent.add(DEMO_TARGET.registrable_domain, "NS", f"ns1.{DEMO_DOMAIN}.")
    parent.add(DEMO_TARGET.registrable_domain, "NS", f"ns2.{DEMO_DOMAIN}.")
    return [parent, zone, *delegated]


def demo_collectors() -> list[BaseCollector]:
    """Only steps that use DNS: TLS, HTTP and the web sources would leave the machine."""
    return [
        DnsCollector(),
        EmailCollector(),
        DnsBruteforceCollector(),
        AxfrCollector(),
        PermutationCollector(),
        SubdomainDnsCollector(),
    ]


@contextlib.contextmanager
def demo_target_allowed() -> Iterator[None]:
    """Lets this process's runner accept the demo name; validation itself is unchanged."""
    # Only the runner module of this process; the API and `validate_domain` stay as they are.
    module: Any = investigation_runner
    original: Callable[[str], DomainTarget] = module.validate_domain

    def validate(raw: str) -> DomainTarget:
        return DEMO_TARGET if raw.strip().lower() == DEMO_DOMAIN else original(raw)

    module.validate_domain = validate
    try:
        yield
    finally:
        module.validate_domain = original


@dataclass
class DemoResult:
    tier1_id: uuid.UUID
    tier2_id: uuid.UUID
    queries: int


async def _verified(sessions: Sessions, zone: FakeZone, open_ns: FakeDnsServer) -> None:
    """A verified row for the demo domain and the TXT record that keeps it valid."""
    token = new_token()
    now = datetime.now(UTC)
    async with sessions() as session:
        await session.execute(
            delete(DomainVerification).where(DomainVerification.domain == DEMO_DOMAIN)
        )
        session.add(
            DomainVerification(
                domain=DEMO_DOMAIN,
                token_hash=hash_token(token),
                method=VerificationMethod.DNS_TXT,
                status=VerificationStatus.VERIFIED,
                created_at=now - timedelta(minutes=5),
                verified_at=now - timedelta(minutes=4),
                last_checked_at=now - timedelta(minutes=4),
                expires_at=now + timedelta(days=30),
                verified_by=open_ns.nameserver.label,
            )
        )
        await session.commit()
    zone.add(f"{CHALLENGE_LABEL}.{DEMO_DOMAIN}", "TXT", record_value(token))


async def _scan(
    sessions: Sessions,
    runner: InvestigationRunner,
    tier: int,
    limits: Tier2Limits,
    announce: Callable[[uuid.UUID, int], None],
) -> uuid.UUID:
    async with sessions() as session:
        row = Investigation(
            domain=DEMO_DOMAIN,
            registrable_domain=DEMO_TARGET.registrable_domain,
            allowed_tier=tier,
            is_demo=True,
            collector_status=initial_collector_status(for_tier(runner.collectors, tier)),
        )
        session.add(row)
        await session.flush()
        if tier >= Tier.ACTIVE:
            session.add(
                tier2_audit.new_record(row.id, DEMO_DOMAIN, datetime.now(UTC), limits.as_dict())
            )
        await session.commit()
    announce(row.id, tier)
    await runner.run(row.id)
    return row.id


async def save_demo(
    sessions: Sessions,
    http: HttpClient,
    limits: Tier2Limits,
    announce: Callable[[uuid.UUID, int], None] = lambda _id, _tier: None,
    stop_signal: StopSignal | None = None,
) -> DemoResult:
    """A Tier 1 scan, then a Tier 2 scan of the demo domain, both marked `is_demo`."""
    zones = demo_zones()
    open_ns = FakeDnsServer(zones, allow_axfr=True, name=f"ns1.{DEMO_DOMAIN}")
    closed_ns = FakeDnsServer(zones, allow_axfr=False, name=f"ns2.{DEMO_DOMAIN}")
    async with running(open_ns, closed_ns):
        locator = StaticLocator([open_ns, closed_ns])
        dns = DnsClient(resolver_for(open_ns), retries=0, concurrency=10)

        def context(target: DomainTarget, allowed_tier: int) -> InvestigationContext:
            return InvestigationContext(
                target=target,
                http=http,
                dns=dns,
                whois=FakeWhois().client,
                allowed_tier=allowed_tier,
                nameservers=locator,
                tier2_limits=limits,
            )

        runner = InvestigationRunner(sessions, demo_collectors(), context, stop_signal=stop_signal)
        await _verified(sessions, zones[1], open_ns)
        with demo_target_allowed():
            tier1 = await _scan(sessions, runner, 1, limits, announce)
            tier2 = await _scan(sessions, runner, 2, limits, announce)
        queries = len(open_ns.queries) + len(closed_ns.queries)
    return DemoResult(tier1, tier2, queries)


async def clean_demo(sessions: Sessions) -> tuple[int, int]:
    """Deletes demo scans (with their assets, findings…) and the demo verification."""
    async with sessions() as session:
        # A demo scan that is still running is left alone.
        scans = await session.execute(
            delete(Investigation).where(
                Investigation.is_demo,
                Investigation.status.not_in(
                    [InvestigationStatus.PENDING, InvestigationStatus.RUNNING]
                ),
            )
        )
        removed = await session.execute(
            delete(DomainVerification).where(DomainVerification.domain == DEMO_DOMAIN)
        )
        await session.commit()
    return scans.rowcount or 0, removed.rowcount or 0  # type: ignore[attr-defined]
