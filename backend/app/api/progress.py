"""Collector states of an investigation, shared by the detail view and the event stream."""

from collections.abc import Sequence

from app.collectors.base import BaseCollector
from app.models import Investigation
from app.schemas.api import CollectorState, InvestigationProgress, SubdomainProgress, Tier2Live

# The collector whose `stats` describe subdomain discovery and verification.
VERIFIER = "subdomain_dns"


def collector_states(
    investigation: Investigation, collectors: Sequence[BaseCollector]
) -> list[CollectorState]:
    # JSONB does not preserve key order.
    order = [c.name for c in collectors]
    names = sorted(
        investigation.collector_status,
        key=lambda name: order.index(name) if name in order else len(order),
    )
    return [CollectorState(name=name, **investigation.collector_status[name]) for name in names]


def build_progress(
    investigation: Investigation,
    collectors: Sequence[BaseCollector],
    tier2: Tier2Live | None = None,
) -> InvestigationProgress:
    states = collector_states(investigation, collectors)
    stats = next((s.stats for s in states if s.name == VERIFIER), {})
    return InvestigationProgress(
        status=investigation.status,
        progress=investigation.progress,
        collectors=states,
        subdomains=SubdomainProgress.model_validate(stats),
        tier2=tier2,
    )
