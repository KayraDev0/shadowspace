"""`make tier2-demo`: Tier 2 end to end against local fake nameservers on 127.0.0.1.

Nothing leaves the machine. The fake nameservers can only be given here, in code: the
application itself only asks nameservers at public addresses, and no setting changes that.
Lives under tests/ so it is never part of the Docker image.

    cd backend && uv run python -m tests.tier2_demo           # print only, no database
    cd backend && uv run python -m tests.tier2_demo --save    # also write demo scans (is_demo)
    cd backend && uv run python -m tests.tier2_demo --clean   # delete the demo scans
"""

import argparse
import asyncio
import uuid
from collections import Counter
from dataclasses import replace
from datetime import UTC, datetime

from app.analyzers.risk_engine import evaluate
from app.collectors.axfr_collector import AxfrCollector
from app.collectors.base import BaseCollector, CollectorRun, InvestigationContext, run_collector
from app.collectors.dag import run_dag
from app.collectors.dns_bruteforce_collector import DnsBruteforceCollector
from app.collectors.permutation_collector import PermutationCollector
from app.collectors.subdomain_dns_collector import SubdomainDnsCollector
from app.core.config import Settings
from app.core.http import HttpClient
from app.core.tier2 import Tier2Budget, Tier2Dns, Tier2Limits, Tier2Session
from app.core.tiers import Tier2Grant
from app.core.wordlists import bruteforce_wordlist, permutation_words
from app.models.enums import AssetType
from app.services.verification import (
    CHALLENGE_LABEL,
    check_challenge,
    hash_token,
    new_token,
    record_value,
)
from tests.fakedns import FakeDnsServer, plain_zone, running, wildcard_zone
from tests.tier2_helpers import fake_context

LIMITS = Tier2Limits(qps=200.0, max_queries=10_000, time_budget_s=120, max_permutations=500)


def _line(text: str = "") -> None:
    print(text, flush=True)


async def _scan(
    http: HttpClient, servers: list[FakeDnsServer], domain: str, token_hash: str
) -> list[CollectorRun]:
    ctx = fake_context(http, servers[0], servers, domain)
    assert ctx.nameservers is not None
    check = await check_challenge(ctx.nameservers, domain, token_hash, now=datetime.now(UTC))
    if not check.ok:
        _line(f"  re-check failed ({check.error}): Tier 2 would not run")
        return []
    now = datetime.now(UTC)
    grant = Tier2Grant(
        verification_id=uuid.uuid4(),
        domain=domain,
        verified_at=now,
        expires_at=now.replace(year=now.year + 1),
        checked_at=now,
        verified_by=check.verified_by or "",
        consent_at=now,
    )
    budget = Tier2Budget(LIMITS, ctx.stop)
    session = Tier2Session(
        grant,
        budget,
        Tier2Dns(ctx.dns, budget),
        ctx.nameservers,
        bruteforce_wordlist(None),
        permutation_words(),
    )
    ctx = replace(ctx, tier2=session, tier2_limits=LIMITS)
    collectors: list[BaseCollector] = [
        DnsBruteforceCollector(),
        AxfrCollector(),
        PermutationCollector(),
        SubdomainDnsCollector(),
    ]

    async def execute(collector: BaseCollector) -> CollectorRun:
        run = await run_collector(collector, ctx)
        if collector.provides_discoveries:
            for asset in run.result.assets:
                if asset.type is AssetType.SUBDOMAIN:
                    ctx.discoveries.add(asset.value, collector.name)
        return run

    runs = await run_dag(collectors, execute, results=ctx.results)
    _report(ctx, runs, budget)
    return runs


def _report(ctx: InvestigationContext, runs: list[CollectorRun], budget: Tier2Budget) -> None:
    for run in runs:
        raw = run.result.raw
        extra = ""
        if run.name == "dns_bruteforce":
            extra = (
                f"found {raw.get('found')}, wildcard answers ignored {raw['wildcard']['filtered']}"
            )
        elif run.name == "permutation":
            extra = (
                f"seeds {raw.get('seeds')}, candidates {raw.get('candidates')}, "
                f"found {raw.get('found')}"
            )
        elif run.name == "axfr":
            states = ", ".join(f"{s['nameserver']}: {s['status']}" for s in raw.get("servers", []))
            extra = f"open={raw.get('open')} ({states})"
        elif run.name == "subdomain_dns":
            extra = f"verified names {raw.get('counts', {}).get('total')}"
        _line(f"  {run.name:<15} {run.status.value:<8} {run.duration_ms:>5} ms  {extra}")
    sources: Counter[str] = Counter()
    for name, found_by in ctx.discoveries.snapshot().items():
        if name != ctx.target.fqdn:
            sources.update(found_by)
    _line(f"  names by source: {dict(sources)}")
    _line(f"  queries: {dict(budget.counts)} (total {budget.total} of {LIMITS.max_queries})")
    facts = {"axfr": next((r.result.raw for r in runs if r.name == "axfr"), {})}
    rules = sorted(m.rule.id for m in evaluate(facts))
    _line(f"  findings from the Tier 2 facts: {rules or 'none'}")


async def main() -> None:
    zones = [plain_zone(), wildcard_zone()]
    open_ns = FakeDnsServer(zones, allow_axfr=True, name="ns1.example.com")
    closed_ns = FakeDnsServer(zones, allow_axfr=False, name="ns2.example.com")
    http = HttpClient(Settings())
    try:
        async with running(open_ns, closed_ns):
            servers = [open_ns, closed_ns]
            _line(
                f"Fake nameservers: {open_ns.nameserver.label} (AXFR allowed), "
                f"{closed_ns.nameserver.label} (AXFR refused)"
            )

            _line("\n1. Ownership verification of example.com")
            token = new_token()
            digest = hash_token(token)
            ctx = fake_context(http, open_ns, servers)
            assert ctx.nameservers is not None
            before = await check_challenge(
                ctx.nameservers, "example.com", digest, now=datetime.now(UTC)
            )
            _line(f"  before the record exists: ok={before.ok} ({before.error})")
            zones[0].add(f"{CHALLENGE_LABEL}.example.com", "TXT", record_value(token))
            after = await check_challenge(
                ctx.nameservers, "example.com", digest, now=datetime.now(UTC)
            )
            _line(
                f"  after publishing {CHALLENGE_LABEL}.example.com: ok={after.ok}, "
                f"answered by {after.verified_by}"
            )

            _line("\n2. Tier 2 scan of example.com (no wildcard)")
            await _scan(http, servers, "example.com", digest)

            _line("\n3. Tier 2 scan of wild.example.com (wildcard *.wild.example.com)")
            zones[1].add(f"{CHALLENGE_LABEL}.wild.example.com", "TXT", record_value(token))
            await _scan(http, servers, "wild.example.com", digest)

            _line("\n4. The TXT record is removed: the next scan's re-check fails")
            zones[0].remove(f"{CHALLENGE_LABEL}.example.com", "TXT")
            await _scan(http, servers, "example.com", digest)
            total = len(open_ns.queries) + len(closed_ns.queries)
            _line(f"\nAll {total} queries went to 127.0.0.1; nothing left this machine.")
    finally:
        await http.aclose()


async def save() -> None:
    """Writes a Tier 1 and a Tier 2 demo scan to the development database."""
    from app.core.db import get_engine, get_sessionmaker
    from app.services.queue import RedisStopSignal, create_redis
    from tests.tier2_demo_save import DEMO_DOMAIN, save_demo

    settings = Settings()
    http = HttpClient(settings)
    redis = None
    try:
        redis = create_redis(settings.redis_url)
        await redis.ping()
    except Exception:
        redis = None  # without Redis the Stop button cannot reach this process
    limits = Tier2Limits(qps=80.0, max_queries=10_000, time_budget_s=300, max_permutations=500)

    def announce(investigation_id: uuid.UUID, tier: int) -> None:
        _line(f"  Tier {tier} scan: http://localhost:5173/investigations/{investigation_id}")

    try:
        _line(f"Demo scans of {DEMO_DOMAIN} against fake nameservers on 127.0.0.1 (marked DEMO)")
        result = await save_demo(
            get_sessionmaker(),
            http,
            limits,
            announce,
            stop_signal=RedisStopSignal(redis) if redis is not None else None,
        )
        _line(f"\nDone. All {result.queries} DNS queries went to 127.0.0.1.")
        _line(f"Tier 2 scan: http://localhost:5173/investigations/{result.tier2_id}")
        _line("Remove with: make tier2-demo-clean")
    finally:
        await http.aclose()
        if redis is not None:
            await redis.aclose()
        await get_engine().dispose()


async def clean() -> None:
    from app.core.db import get_engine, get_sessionmaker
    from tests.tier2_demo_save import clean_demo

    try:
        scans, verifications = await clean_demo(get_sessionmaker())
    finally:
        await get_engine().dispose()
    _line(f"Removed {scans} demo scans and {verifications} demo verification.")
    _line("Tier 2 audit records are append-only and were kept.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--save", action="store_true", help="write demo scans to the database")
    mode.add_argument("--clean", action="store_true", help="delete the demo scans")
    args = parser.parse_args()
    asyncio.run(save() if args.save else clean() if args.clean else main())
