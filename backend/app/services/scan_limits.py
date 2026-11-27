"""Which limits an investigation ran with, compared with what a new one would use.

A scan started with a temporary setting (say HTTP_HOST_LIMIT=1) must not be repeated
with a wider one without the user being told: it would contact more hosts.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.core.config import Settings


@dataclass(frozen=True)
class ChangedLimit:
    # The name of the environment variable.
    setting: str
    used: int
    current: int


# setting -> its key in `targets.limits`, and where older scans mention it: the
# collector and the warning code, which only appears when the limit was reached.
_LIMITS = {
    "HTTP_HOST_LIMIT": ("host_limit", "targets", "host_limit"),
    "SUBDOMAIN_MAX": ("subdomain_max", "subdomain_dns", "subdomain_limit"),
}


def _from_warning(state: Mapping[str, Any], code: str, param: str = "limit") -> int | None:
    for warning in state.get("warnings", ()):
        name, *params = str(warning).split("|")
        if name != code:
            continue
        for item in params:
            key, _, value = item.partition("=")
            if key == param and value.isdigit():
                return int(value)
    return None


def with_recorded_limits(
    facts: Mapping[str, Mapping[str, Any]], collector_status: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Completes what SUBDOMAIN_MAX left out from the collectors' warnings.

    Older scans say it only there. A source also cuts its own list, at a multiple of the
    setting: how many of those names others reported too is unknown, so the total is
    then only a lower bound. The address limit of older scans cannot be recovered: its
    warning has no total.
    """
    result: dict[str, Any] = dict(facts)
    subdomain = facts.get("subdomain")
    if subdomain is None:
        return result
    limited = subdomain.get("limited")
    if limited is None:
        state = collector_status.get("subdomain_dns", {})
        limit = _from_warning(state, "subdomain_limit")
        dropped = _from_warning(state, "subdomain_limit", "dropped")
        if limit is None or dropped is None:
            return result
        limited = {"selected": limit, "skipped": dropped}
    cut_earlier = any(
        _from_warning(state, "subdomain_limit") is not None
        for name, state in collector_status.items()
        if name != "subdomain_dns"
    )
    if cut_earlier:
        limited = {**limited, "at_least": True}
    result["subdomain"] = {**subdomain, "limited": limited}
    return result


def recorded_limits(
    facts: Mapping[str, Mapping[str, Any]],
    collector_status: Mapping[str, Mapping[str, Any]],
) -> dict[str, int | None]:
    """Setting -> the value a scan ran with; None when the scan does not say."""
    recorded = facts.get("targets", {}).get("limits", {})
    used: dict[str, int | None] = {}
    for setting, (key, collector, code) in _LIMITS.items():
        value = recorded.get(key)
        if value is None:
            value = _from_warning(collector_status.get(collector, {}), code)
        used[setting] = value
    return used


def changed_limits(
    facts: Mapping[str, Mapping[str, Any]],
    collector_status: Mapping[str, Mapping[str, Any]],
    settings: Settings,
) -> list[ChangedLimit]:
    current = {"HTTP_HOST_LIMIT": settings.http_host_limit, "SUBDOMAIN_MAX": settings.subdomain_max}
    return [
        ChangedLimit(setting, used, current[setting])
        for setting, used in recorded_limits(facts, collector_status).items()
        if used is not None and used != current[setting]
    ]
