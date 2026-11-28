"""One zone transfer (AXFR) attempt per authoritative nameserver. Tier 2.

Only for a zone whose apex lies within the verified domain. A nameserver that hands out
the zone is reported (rule DNS-AXFR); the names in it below the investigated name enter
the normal pipeline with the source `axfr`.
"""

import time
from typing import Any, ClassVar

from app.collectors.base import BaseCollector, CollectorResult, InvestigationContext
from app.collectors.tier2_sweep import add_names, session_or_skip, stop_warning
from app.core.config import TIER2_MAX_TIME_BUDGET_S
from app.core.messages import message
from app.core.tier2 import BudgetExhaustedError, XfrResult, XfrStatus, zone_transfer
from app.core.tiers import Tier, in_domain

METHOD = "axfr"
# Records read from one transfer; a larger zone is reported as truncated.
MAX_RECORDS = 50_000
_HOST_TYPES = {"A", "AAAA", "CNAME"}
_SAMPLE = 50


def host_names(results: list[XfrResult], below: str) -> list[str]:
    names: set[str] = set()
    for result in results:
        for record in result.records:
            labels = record.name.split(".")
            if (
                record.rdtype in _HOST_TYPES
                and record.name != below
                and in_domain(record.name, below)
                and not any(label.startswith(("_", "*")) for label in labels)
            ):
                names.add(record.name)
    return sorted(names)


class AxfrCollector(BaseCollector):
    name = "axfr"
    tier = Tier.ACTIVE
    namespace = "axfr"
    category = "dns"
    timeout_s: ClassVar[float] = TIER2_MAX_TIME_BUDGET_S + 60
    provides_discoveries = True
    handles_stop = True

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        session, result = session_or_skip(ctx)
        if session is None:
            return result
        started = time.perf_counter()
        servers = await session.locator.locate(ctx.target.fqdn)
        result.raw = {"checked": False, "zone": servers.zone}
        if servers.error or servers.zone is None:
            result.errors.append(message(servers.error or "no_nameservers"))
            return result
        zone = servers.zone
        if not session.grant.covers(zone):
            # e.g. sub.example.com is verified, but the zone is example.com.
            result.warnings.append(message("axfr_zone_outside_scope", zone=zone))
            result.raw["outside_scope"] = True
            return result

        attempts: list[tuple[str, XfrResult]] = []
        try:
            for ns in servers.nameservers:
                await session.budget.acquire(METHOD)
                attempts.append((ns.label, await zone_transfer(ns, zone, max_records=MAX_RECORDS)))
        except BudgetExhaustedError as exc:
            result.warnings += stop_warning(exc.reason)

        statuses = [r.status for _, r in attempts]
        open_servers = [label for label, r in attempts if r.status is XfrStatus.ALLOWED]
        # Unknown unless every nameserver gave a clear answer or one handed out the zone.
        is_open: bool | None = True if open_servers else None
        if attempts and not open_servers and all(s is XfrStatus.REFUSED for s in statuses):
            is_open = False
        transferred = [r for _, r in attempts if r.status is XfrStatus.ALLOWED]
        names = host_names(transferred, ctx.target.fqdn)[: ctx.subdomain_max]
        add_names(ctx, result, names, self.name)
        records = [rec for r in transferred for rec in r.records]
        servers_out: list[dict[str, Any]] = [
            {
                "nameserver": label,
                "status": r.status.value,
                "records": len(r.records),
                "error": r.error,
            }
            for label, r in attempts
        ]
        result.raw |= {
            "checked": bool(attempts),
            "open": is_open,
            "open_servers": open_servers,
            "servers": servers_out,
            "record_count": len(records),
            "names": len(names),
            "truncated": any(r.truncated for r in transferred),
            "sample": [f"{r.name} {r.rdtype} {r.value}" for r in records[:_SAMPLE]],
            "queries": session.budget.counts[METHOD],
            "duration_ms": round((time.perf_counter() - started) * 1000),
        }
        return result
