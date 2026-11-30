"""Central enforcement of collection tiers (project security rules, section 1).

Three layers:
* `ensure_collector_allowed` decides whether a collector may run at all. Tier 2 needs
  `allowed_tier >= 2` and a `Tier2Grant`: a verification of the domain (or a parent of it)
  that was re-checked against the live TXT record at the start of this scan.
* `passive_scope` marks the code running inside it as Tier 0 for a target; the HTTP,
  WHOIS and DNS clients call `ensure_host_allowed` and refuse to touch that target.
* `ensure_active_name_allowed`: every Tier 2 query name must lie within the grant.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum
from uuid import UUID


class Tier(IntEnum):
    PASSIVE = 0
    LIGHT = 1
    ACTIVE = 2


class TierNotAllowedError(Exception):
    pass


class PassiveViolationError(Exception):
    """A Tier 0 code path tried to contact the target."""


class Tier2ScopeError(Exception):
    """A Tier 2 code path tried to query a name outside the verified domain."""


@dataclass(frozen=True)
class Tier2Grant:
    """Permission for this scan's Tier 2 work.

    Verified: a verification that passed its re-check right before the Tier 2 work.
    Unverified (TIER2_REQUIRE_VERIFICATION=false): only the user's consent; the scope is then
    the scanned name. Either way Tier 2 may only touch `domain` and the names below it.
    """

    verification_id: UUID | None
    domain: str
    verified_at: datetime | None
    expires_at: datetime | None
    checked_at: datetime
    verified_by: str
    consent_at: datetime

    @property
    def verified(self) -> bool:
        return self.verification_id is not None

    def covers(self, name: str) -> bool:
        return in_domain(name, self.domain)


def in_domain(name: str, domain: str) -> bool:
    name, domain = _normalize(name), _normalize(domain)
    return bool(domain) and (name == domain or name.endswith(f".{domain}"))


def ensure_collector_allowed(
    collector_tier: int,
    *,
    allowed_tier: int,
    grant: Tier2Grant | None = None,
    target: str | None = None,
    now: datetime | None = None,
) -> None:
    tier = Tier(collector_tier)
    if tier > allowed_tier:
        raise TierNotAllowedError(f"tier {tier} exceeds allowed tier {allowed_tier}")
    if tier < Tier.ACTIVE:
        return
    if grant is None:
        raise TierNotAllowedError("tier 2 requires a grant (consent, and verification if required)")
    if target is None or not grant.covers(target):
        raise TierNotAllowedError("tier 2 target is outside the granted domain")
    if grant.verified and (now is None or grant.expires_at is None or now >= grant.expires_at):
        raise TierNotAllowedError("tier 2 domain verification has expired")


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


_active_domain: ContextVar[str | None] = ContextVar("active_domain", default=None)


@contextmanager
def active_scope(grant: Tier2Grant) -> Iterator[None]:
    """Marks the code inside as Tier 2 work limited to `grant.domain`."""
    token = _active_domain.set(_normalize(grant.domain))
    try:
        yield
    finally:
        _active_domain.reset(token)


def ensure_active_name_allowed(name: str) -> None:
    """Tier 2 traffic only ever asks about names within the verified domain."""
    domain = _active_domain.get()
    if domain is None:
        raise Tier2ScopeError("tier 2 query outside an active scope")
    if not in_domain(name, domain):
        raise Tier2ScopeError(f"{_normalize(name)} is outside the verified domain {domain}")


def _normalize(host: str) -> str:
    return host.strip().rstrip(".").lower()
