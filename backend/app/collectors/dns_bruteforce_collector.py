"""DNS brute-force of first-level labels below the investigated name. Tier 2.

Runs only with a Tier 2 grant (verified ownership, re-checked for this scan). Only A
queries through the resolver, within TIER2_DNS_QPS / TIER2_MAX_QUERIES /
TIER2_TIME_BUDGET_S. Names answered by the zone's wildcard are not counted as found.
Found names enter the normal pipeline (DNS verification, host selection, TLS/HTTP).
"""

import time
from collections.abc import Callable
from typing import ClassVar

from app.collectors.base import BaseCollector, CollectorResult, InvestigationContext
from app.collectors.tier2_sweep import (
    add_names,
    probe_wildcard,
    random_label,
    session_or_skip,
    stop_warning,
    sweep,
    wildcard_facts,
)
from app.core.config import TIER2_MAX_TIME_BUDGET_S
from app.core.messages import message
from app.core.tier2 import BudgetExhaustedError
from app.core.tiers import Tier

METHOD = "bruteforce"


class DnsBruteforceCollector(BaseCollector):
    name = "dns_bruteforce"
    tier = Tier.ACTIVE
    namespace = "dns_bruteforce"
    category = "subdomain"
    # The real limit is TIER2_TIME_BUDGET_S, checked before every query.
    timeout_s: ClassVar[float] = TIER2_MAX_TIME_BUDGET_S + 60
    provides_discoveries = True
    handles_stop = True

    def __init__(self, label: Callable[[], str] = random_label) -> None:
        self._label = label

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        session, result = session_or_skip(ctx)
        if session is None:
            return result
        started = time.perf_counter()
        zone = ctx.target.fqdn
        wordlist = session.wordlist
        known = set(ctx.discoveries.snapshot())
        names = [f"{label}.{zone}" for label in wordlist.labels]
        candidates = [n for n in names if n not in known and len(n) <= 253]
        result.raw = {
            "checked": False,
            "zone": zone,
            "wordlist": {
                "name": wordlist.name,
                "source": wordlist.source,
                "sha256": wordlist.sha256,
                "labels": len(wordlist.labels),
                "rejected_lines": wordlist.rejected,
            },
            "candidates": len(candidates),
        }
        try:
            wildcard = await probe_wildcard(session, zone, METHOD, self._label)
        except BudgetExhaustedError as exc:
            result.warnings += stop_warning(exc.reason)
            return result
        if wildcard.enabled is None:
            result.errors.append(message("tier2_wildcard_unknown", zone=zone))
            return result
        swept = await sweep(ctx, session, [(n, wildcard) for n in candidates], METHOD)
        add_names(ctx, result, swept.found, self.name)
        result.warnings += stop_warning(swept.stop_reason)
        result.raw |= {
            "checked": True,
            "queried": swept.queried,
            "found": len(swept.found),
            "failed": swept.failed,
            "wildcard": wildcard_facts(wildcard, swept.wildcard_filtered),
            "stopped_reason": swept.stop_reason.value if swept.stop_reason else None,
            "queries": session.budget.counts[METHOD],
            "duration_ms": round((time.perf_counter() - started) * 1000),
        }
        return result
