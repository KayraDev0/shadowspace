"""Central enforcement of collection tiers (project security rules, section 1).

Two layers:
* `ensure_collector_allowed` decides whether a collector may run at all.
* `passive_scope` marks the code running inside it as Tier 0 for a target; the HTTP,
  WHOIS and DNS clients call `ensure_host_allowed` and refuse to touch that target.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from enum import IntEnum


class Tier(IntEnum):
    PASSIVE = 0
    LIGHT = 1
    ACTIVE = 2


class TierNotAllowedError(Exception):
    pass


class PassiveViolationError(Exception):
    """A Tier 0 code path tried to contact the target."""


def ensure_collector_allowed(
    collector_tier: int, *, allowed_tier: int, ownership_verified: bool = False
) -> None:
    tier = Tier(collector_tier)
    if tier > allowed_tier:
        raise TierNotAllowedError(f"tier {tier} exceeds allowed tier {allowed_tier}")
    if tier >= Tier.ACTIVE and not ownership_verified:
        raise TierNotAllowedError("tier 2 requires verified domain ownership")


_passive_target: ContextVar[str | None] = ContextVar("passive_target", default=None)


@contextmanager
def passive_scope(target_domain: str) -> Iterator[None]:
    token = _passive_target.set(_normalize(target_domain))
    try:
        yield
    finally:
        _passive_target.reset(token)


def ensure_host_allowed(host: str) -> None:
    target = _passive_target.get()
    if target is None:
        return
    name = _normalize(host)
    if name == target or name.endswith(f".{target}"):
        raise PassiveViolationError(f"passive collector may not contact target host {name}")


# The only DNS a Tier 0 collector may use: Team Cymru's IP-to-ASN service, which answers
# TXT queries from its own zone (`origin.asn`, `origin6.asn` and `AS<n>.asn.cymru.com`).
_PASSIVE_TXT_ZONE = "asn.cymru.com"


def ensure_dns_allowed(name: str, rdtype: str) -> None:
    """Resolving target names reaches its nameservers, which is Tier 1."""
    if _passive_target.get() is None:
        return
    if rdtype.upper() == "TXT" and _normalize(name).endswith(f".{_PASSIVE_TXT_ZONE}"):
        # Still refused when the investigated domain owns the zone.
        ensure_host_allowed(name)
        return
    raise PassiveViolationError("passive collector may not use the DNS client")


def _normalize(host: str) -> str:
    return host.strip().rstrip(".").lower()
