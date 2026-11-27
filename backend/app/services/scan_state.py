"""What a finished scan saw: its facts, which categories it saw only in part, its grades.

Shared by the investigation page, the diff, the history and the report, so that all of
them judge a scan the same way.
"""

import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.grading import CategoryGrade, Graded, grade_categories
from app.analyzers.https_offer import with_https_offer
from app.collectors.base import BaseCollector
from app.models import RawEvidence
from app.services.scan_limits import with_recorded_limits

Facts = dict[str, Any]

# Warnings saying that only part of the data could be collected.
_PARTIAL_WARNINGS = frozenset(
    {
        "asn_failures",
        "contact_incomplete",
        "internetdb_failures",
        "internetdb_unreachable",
        "lookup_incomplete",
        "rate_limited",
        "takeover_dns_failures",
        "trust_store_unavailable",
    }
)


def incomplete_categories(
    statuses: Mapping[str, Any], categories: Mapping[str, str]
) -> frozenset[str]:
    return frozenset(
        categories.get(name, name)
        for name, state in statuses.items()
        if is_incomplete(name, state, categories)
    )


def warning_codes(state: Mapping[str, Any]) -> set[str]:
    return {str(warning).split("|", 1)[0] for warning in state.get("warnings", [])}


def is_incomplete(name: str, state: Mapping[str, Any], categories: Mapping[str, str]) -> bool:
    # A skipped collector without errors is optional (e.g. Subfinder is not installed).
    if state.get("errors"):
        return True
    # A source that hit a limit of its own, or of the source, returned only part of its
    # data. SUBDOMAIN_MAX is ours: the grade shows it as coverage instead.
    if categories.get(name) == "subdomain" and warning_codes(state) - {"subdomain_limit"}:
        return True
    if _PARTIAL_WARNINGS & warning_codes(state):
        return True
    return bool(state.get("status") not in {"done", "skipped"})


async def load_raw_facts(
    session: AsyncSession, investigation_id: uuid.UUID, collectors: Sequence[BaseCollector]
) -> Facts:
    """Collector facts by namespace, exactly as the risk rules saw them."""
    namespaces = {c.name: c.namespace for c in collectors}
    evidence = await session.scalars(
        select(RawEvidence).where(RawEvidence.investigation_id == investigation_id)
    )
    return {namespaces.get(item.collector, item.collector): item.payload for item in evidence}


def rule_facts(raw: Facts) -> Facts:
    """What `evaluate` gets, as in `InvestigationRunner._persist`."""
    return with_https_offer(raw)


def graded_facts(raw: Facts, collector_status: Mapping[str, Any]) -> Facts:
    # Judged together, as when the findings were made.
    return with_https_offer(with_recorded_limits(raw, collector_status))


def scan_grades(
    findings: Sequence[Graded],
    facts: Facts,
    collector_status: Mapping[str, Any],
    collectors: Sequence[BaseCollector],
) -> list[CategoryGrade]:
    categories = {c.name: c.grade_category for c in collectors}
    return grade_categories(findings, facts, incomplete_categories(collector_status, categories))
