"""What the wildcard probe hands to the collectors that contact hosts."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from app.collectors.base import InvestigationContext
from app.collectors.targets_collector import Host, selected_hosts

if TYPE_CHECKING:
    from app.collectors.http_collector import Fetcher, HostReport

PROBE_NAME = "wildcard_probe"


@dataclass(frozen=True)
class ProbeData:
    # Hosts the probe already examined: they are not contacted again.
    tls: Mapping[str, dict[str, Any]] = field(default_factory=dict)
    reports: Mapping[str, "HostReport"] = field(default_factory=dict)
    fetcher: "Fetcher | None" = None
    # Answer like their wildcard's representative.
    defaults: frozenset[str] = frozenset()
    # Given up on: their wildcard kept giving its default answer.
    dropped: frozenset[str] = frozenset()


def probe_data(ctx: InvestigationContext) -> ProbeData:
    result = ctx.results.get(PROBE_NAME)
    data: ProbeData = result.artifacts.get("data", ProbeData()) if result else ProbeData()
    return data


def contact_hosts(ctx: InvestigationContext) -> tuple[Host, ...]:
    dropped = probe_data(ctx).dropped
    return tuple(h for h in selected_hosts(ctx) if h.name not in dropped)
