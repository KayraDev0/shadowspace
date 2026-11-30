"""Permutations of names already found with high confidence. Tier 2.

Seeds are names below the investigated name that DNS brute-force or a zone transfer found,
or that certificate logs or at least two independent sources report. Candidates in the
style of altdns (`dev-api`, `api-dev`, `dev.api`) are built from the bundled word list
(Apache-2.0, see app/wordlists/README.md); at most TIER2_MAX_PERMUTATIONS of them,
spread over the seeds. Every parent zone is probed for a wildcard first.
"""

import time
from collections.abc import Callable, Iterator, Sequence
from typing import ClassVar

from app.collectors.base import BaseCollector, CollectorResult, InvestigationContext
from app.collectors.name_ranking import source_families
from app.collectors.subdomain_facts import CERT_SOURCES
from app.collectors.tier2_sweep import (
    ZoneWildcard,
    add_names,
    probe_wildcard,
    random_label,
    session_or_skip,
    stop_warning,
    sweep,
)
from app.core.config import TIER2_MAX_TIME_BUDGET_S
from app.core.tier2 import BudgetExhaustedError, StopReason
from app.core.tiers import Tier, in_domain

METHOD = "permutation"
TIER2_SOURCES = frozenset({"dns_bruteforce", "axfr"})
MAX_SEEDS = 100
# Parent zones probed for a wildcard; candidates below other parents are dropped.
MAX_PROBED_ZONES = 20
_MAX_LABEL = 63
_MAX_NAME = 253


def is_seed(sources: Sequence[str]) -> bool:
    return bool(
        TIER2_SOURCES.intersection(sources)
        or CERT_SOURCES.intersection(sources)
        or len(source_families(sources)) >= 2
    )


def seeds(discovered: dict[str, list[str]], zone: str) -> list[str]:
    chosen = [
        name
        for name, sources in discovered.items()
        if name != zone and in_domain(name, zone) and is_seed(sources)
    ]
    # Shallow names first: they are the likeliest pattern for siblings.
    chosen.sort(key=lambda name: (name.count("."), name))
    return chosen[:MAX_SEEDS]


def _forms(seed: str, word: str) -> Iterator[str]:
    label, _, parent = seed.partition(".")
    yield f"{word}-{label}.{parent}"
    yield f"{label}-{word}.{parent}"
    yield f"{word}.{seed}"


def candidates(
    seed_names: Sequence[str], words: Sequence[str], known: set[str], limit: int
) -> list[str]:
    """Round-robin over the seeds, so a low limit still covers every seed."""
    out: dict[str, None] = {}
    for word in words:
        for seed in seed_names:
            for name in _forms(seed, word):
                if len(out) >= limit:
                    return list(out)
                first = name.partition(".")[0]
                if len(first) <= _MAX_LABEL and len(name) <= _MAX_NAME and name not in known:
                    out[name] = None
    return list(out)


class PermutationCollector(BaseCollector):
    name = "permutation"
    tier = Tier.ACTIVE
    namespace = "permutation"
    category = "subdomain"
    timeout_s: ClassVar[float] = TIER2_MAX_TIME_BUDGET_S + 60
    # Reads the names of every other source, and adds its own before verification.
    provides_discoveries = True
    consumes_discoveries = True
    handles_stop = True

    def __init__(self, label: Callable[[], str] = random_label) -> None:
        self._label = label

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        session, result = session_or_skip(ctx)
        if session is None:
            return result
        started = time.perf_counter()
        zone = ctx.target.fqdn
        discovered = ctx.discoveries.snapshot()
        seed_names = seeds(discovered, zone)
        names = candidates(
            seed_names,
            session.permutation_words.labels,
            set(discovered),
            session.limits.max_permutations,
        )
        result.raw = {
            "checked": False,
            "seeds": len(seed_names),
            "candidates": len(names),
            "limit": session.limits.max_permutations,
            "limit_reached": len(names) >= session.limits.max_permutations,
            "words": {
                "name": session.permutation_words.name,
                "sha256": session.permutation_words.sha256,
            },
        }
        wildcards: dict[str, ZoneWildcard] = {}
        stop: StopReason | None = None
        try:
            for name in names:
                parent = name.partition(".")[2]
                if parent not in wildcards and len(wildcards) < MAX_PROBED_ZONES:
                    wildcards[parent] = await probe_wildcard(session, parent, METHOD, self._label)
        except BudgetExhaustedError as exc:
            stop = exc.reason
        # Unprobed or undecided zones: their candidates cannot be judged, so are not asked.
        judged = [
            (name, wildcards[parent])
            for name in names
            if (parent := name.partition(".")[2]) in wildcards
            and wildcards[parent].enabled is not None
        ]
        swept = await sweep(ctx, session, judged, METHOD) if stop is None else None
        found = swept.found if swept else []
        add_names(ctx, result, found, self.name)
        stop = stop or (swept.stop_reason if swept else None)
        result.warnings += stop_warning(stop)
        result.raw |= {
            "checked": True,
            "probed_zones": len(wildcards),
            "wildcard_zones": sorted(z for z, w in wildcards.items() if w.enabled),
            "skipped_candidates": len(names) - len(judged),
            "queried": swept.queried if swept else 0,
            "found": len(found),
            "wildcard_filtered": swept.wildcard_filtered if swept else 0,
            "stopped_reason": stop.value if stop else None,
            "queries": session.budget.counts[METHOD],
            "duration_ms": round((time.perf_counter() - started) * 1000),
        }
        return result
