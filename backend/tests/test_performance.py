"""5,000 subdomains must be processed and written in under 5 seconds (offline DNS)."""

import time

import pytest
import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.collectors.base import BaseCollector, InvestigationContext
from app.collectors.subdomain_dns_collector import SubdomainDnsCollector
from app.collectors.subdomains import Fetched, SubdomainSource
from app.core.validation import DomainTarget
from app.models import Asset, Finding, Investigation, Relation
from app.models.enums import InvestigationStatus
from app.services.investigation_runner import InvestigationRunner, initial_collector_status
from tests.conftest import ContextFactory
from tests.fakes import Zone

COUNT = 5000


class Bulk(SubdomainSource):
    def __init__(self, name: str) -> None:
        super().__init__()
        self.name = name  # type: ignore[misc]
        self.namespace = name  # type: ignore[misc]

    async def fetch(self, ctx: InvestigationContext, result: Fetched) -> None:
        result.names.update(f"host{index}.example.com" for index in range(COUNT))


def zone() -> Zone:
    """A third resolve directly, a third through a CNAME and a third not at all."""
    records: Zone = {}
    for index in range(COUNT):
        name = f"host{index}.example.com"
        address = f"10.{index // 250}.{index % 250}.1"
        if index % 3 == 0:
            records[name] = {"A": [address]}
        elif index % 3 == 1:
            records[name] = {"CNAME": [f"lb{index % 50}.example.net."], "A": [address]}
    return records


@pytest.mark.perf
async def test_five_thousand_subdomains(
    db_sessions: async_sessionmaker[AsyncSession], make_context: ContextFactory
) -> None:
    records = zone()
    # Two sources with the same names also exercise the merge.
    collectors: list[BaseCollector] = [Bulk("crtsh"), Bulk("otx"), SubdomainDnsCollector()]

    def context(target: DomainTarget, allowed_tier: int) -> InvestigationContext:
        return make_context(target.fqdn, zone=records, allowed_tier=allowed_tier)

    runner = InvestigationRunner(db_sessions, collectors, context)
    async with db_sessions() as session:
        row = Investigation(
            domain="example.com",
            registrable_domain="example.com",
            collector_status=initial_collector_status(collectors),
        )
        session.add(row)
        await session.commit()

    with structlog.testing.capture_logs():
        started = time.perf_counter()
        await runner.run(row.id)
        elapsed = time.perf_counter() - started

    async with db_sessions() as session:
        stored = await session.get(Investigation, row.id, populate_existing=True)
        assert stored is not None and stored.status is InvestigationStatus.DONE

        async def total(model: type[Asset] | type[Relation], kind: str) -> int:
            query = select(func.count()).select_from(model)
            query = query.where(model.investigation_id == row.id, model.type == kind)
            return (await session.execute(query)).scalar_one()

        assert await total(Asset, "subdomain") == COUNT
        assert await total(Relation, "has_subdomain") == COUNT
        assert await total(Relation, "cname_to") == len(range(1, COUNT, 3))
        findings = await session.scalars(select(Finding).where(Finding.investigation_id == row.id))
        assert {"SUBDOMAIN-002", "SUBDOMAIN-006"} <= {f.rule_id for f in findings}
    print(f"\n{COUNT} subdomains in {elapsed:.2f}s")
    assert elapsed < 5, f"took {elapsed:.2f}s"
