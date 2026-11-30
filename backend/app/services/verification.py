"""Domain ownership verification with a DNS TXT challenge.

The user publishes `_shadowspace-challenge.<domain> TXT "shadowspace-verify=<token>"`.
The record is read straight from the zone's authoritative nameservers. Only the SHA-256
digest of the token is stored; candidates are compared in constant time.

A verification covers the domain and the names below it. Pending tokens last 7 days and a
verification 30 days. Every Tier 2 scan re-reads the record (`recheck_for_scan`); when it is
gone the verification is revoked and the scan runs with Tier 1 only.
"""

import hashlib
import hmac
import secrets
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.tier2 import DirectAnswer, DirectStatus, Nameserver, NameserverLocator, query_txt
from app.core.tiers import Tier2Grant, in_domain
from app.core.validation import DomainTarget
from app.models import DomainVerification
from app.models.enums import VerificationMethod, VerificationStatus

CHALLENGE_LABEL = "_shadowspace-challenge"
VALUE_PREFIX = "shadowspace-verify="
PENDING_TTL = timedelta(days=7)
VERIFIED_TTL = timedelta(days=30)
# 32 random bytes, URL-safe base64 (43 characters).
_TOKEN_BYTES = 32

QueryTxt = Callable[[Nameserver, str], Awaitable[DirectAnswer]]


class VerificationError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def challenge_name(domain: str) -> str:
    return f"{CHALLENGE_LABEL}.{domain}"


def new_token() -> str:
    return secrets.token_urlsafe(_TOKEN_BYTES)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def record_value(token: str) -> str:
    return f"{VALUE_PREFIX}{token}"


def matches(values: Iterable[str], token_hash: str) -> bool:
    found = False
    for value in values:
        if not value.startswith(VALUE_PREFIX):
            continue
        candidate = hash_token(value[len(VALUE_PREFIX) :].strip())
        # Every candidate is compared; the comparison itself takes constant time.
        found = hmac.compare_digest(candidate, token_hash) or found
    return found


@dataclass(frozen=True)
class CheckResult:
    ok: bool
    checked_at: datetime
    verified_by: str | None = None
    # Message code when not ok.
    error: str | None = None


async def check_challenge(
    locator: NameserverLocator,
    domain: str,
    token_hash: str,
    *,
    now: datetime,
    query: QueryTxt = query_txt,
) -> CheckResult:
    """Ask each authoritative nameserver until one serves the expected record."""
    servers = await locator.locate(domain)
    if servers.error or not servers.nameservers:
        return CheckResult(False, now, error=servers.error or "no_nameservers")
    answered = False
    for ns in servers.nameservers:
        answer = await query(ns, challenge_name(domain))
        if answer.status is DirectStatus.ERROR:
            continue
        answered = True
        if answer.status is DirectStatus.OK and matches(answer.values, token_hash):
            return CheckResult(True, now, verified_by=ns.label)
    return CheckResult(False, now, error="record_not_found" if answered else "query_failed")


@dataclass(frozen=True)
class Created:
    verification: DomainVerification
    # Shown once; only its digest is stored.
    token: str


def _now() -> datetime:
    return datetime.now(UTC)


def refresh_expiry(row: DomainVerification, now: datetime) -> bool:
    """Mark a run-out token or verification as expired. True when it changed."""
    active = (VerificationStatus.PENDING, VerificationStatus.VERIFIED)
    if row.status in active and row.expires_at <= now:
        row.status = VerificationStatus.EXPIRED
        return True
    return False


async def get(session: AsyncSession, domain: str) -> DomainVerification | None:
    row = await session.scalar(
        select(DomainVerification).where(DomainVerification.domain == domain)
    )
    if row is not None and refresh_expiry(row, _now()):
        await session.commit()
    return row


async def list_all(session: AsyncSession) -> list[DomainVerification]:
    statement = select(DomainVerification).order_by(DomainVerification.domain)
    rows = list(await session.scalars(statement))
    now = _now()
    if any([refresh_expiry(row, now) for row in rows]):
        await session.commit()
    return rows


async def create(session: AsyncSession, target: DomainTarget) -> Created:
    """A new token for `target`; replaces any earlier token or verification of it."""
    token = new_token()
    now = _now()
    row = await session.scalar(
        select(DomainVerification).where(DomainVerification.domain == target.fqdn)
    )
    if row is None:
        row = DomainVerification(domain=target.fqdn)
        session.add(row)
    row.token_hash = hash_token(token)
    row.method = VerificationMethod.DNS_TXT
    row.status = VerificationStatus.PENDING
    row.created_at = now
    row.verified_at = None
    row.verified_by = None
    row.expires_at = now + PENDING_TTL
    row.last_checked_at = None
    row.last_error = None
    await session.commit()
    await session.refresh(row)
    return Created(row, token)


async def verify(
    session: AsyncSession, locator: NameserverLocator, domain: str, *, query: QueryTxt = query_txt
) -> DomainVerification:
    row = await get(session, domain)
    if row is None:
        raise VerificationError("verification_not_found")
    if row.status is not VerificationStatus.PENDING:
        raise VerificationError(f"verification_{row.status.value}")
    now = _now()
    result = await check_challenge(locator, domain, row.token_hash, now=now, query=query)
    row.last_checked_at = result.checked_at
    row.last_error = result.error
    if result.ok:
        row.status = VerificationStatus.VERIFIED
        row.verified_at = result.checked_at
        row.verified_by = result.verified_by
        row.expires_at = result.checked_at + VERIFIED_TTL
    await session.commit()
    await session.refresh(row)
    return row


async def revoke(session: AsyncSession, domain: str) -> DomainVerification:
    row = await get(session, domain)
    if row is None:
        raise VerificationError("verification_not_found")
    row.status = VerificationStatus.REVOKED
    row.last_error = "revoked_by_user"
    await session.commit()
    await session.refresh(row)
    return row


def covering_names(fqdn: str, registrable_domain: str) -> list[str]:
    """`fqdn` and its parents up to the registrable domain, most specific first."""
    names = [fqdn]
    while names[-1] != registrable_domain and "." in names[-1]:
        names.append(names[-1].partition(".")[2])
    return names


@dataclass(frozen=True)
class Eligibility:
    """Whether a Tier 2 scan of a name may be requested (re-checked again at scan start)."""

    eligible: bool
    reason: str | None
    verification: DomainVerification | None


async def eligibility(session: AsyncSession, target: DomainTarget) -> Eligibility:
    names = covering_names(target.fqdn, target.registrable_domain)
    rows = list(
        await session.scalars(
            select(DomainVerification).where(DomainVerification.domain.in_(names))
        )
    )
    now = _now()
    if any([refresh_expiry(row, now) for row in rows]):
        await session.commit()
    # Most specific first.
    rows.sort(key=lambda row: names.index(row.domain))
    for row in rows:
        if row.status is VerificationStatus.VERIFIED and in_domain(target.fqdn, row.domain):
            return Eligibility(True, None, row)
    if any(row.status is VerificationStatus.EXPIRED for row in rows):
        return Eligibility(False, "tier2_expired", rows[0])
    if rows:
        return Eligibility(False, f"tier2_{rows[0].status.value}", rows[0])
    # A verification of a name below the target does not cover the target.
    return Eligibility(False, "tier2_not_verified", None)


def unverified_grant(target: DomainTarget, consent_at: datetime) -> Tier2Grant:
    """TIER2_REQUIRE_VERIFICATION=false: consent only, scoped to the scanned name."""
    return Tier2Grant(
        verification_id=None,
        domain=target.fqdn,
        verified_at=None,
        expires_at=None,
        checked_at=_now(),
        verified_by="",
        consent_at=consent_at,
    )


@dataclass(frozen=True)
class Recheck:
    grant: Tier2Grant | None
    verification: DomainVerification | None
    checked_at: datetime
    error: str | None = None


async def recheck_for_scan(
    session: AsyncSession,
    locator: NameserverLocator,
    target: DomainTarget,
    consent_at: datetime,
    *,
    query: QueryTxt = query_txt,
) -> Recheck:
    """Re-read the TXT record right before Tier 2 runs; revoke when it is gone."""
    found = await eligibility(session, target)
    now = _now()
    row = found.verification
    if not found.eligible or row is None:
        return Recheck(None, row, now, found.reason or "tier2_not_verified")
    result = await check_challenge(locator, row.domain, row.token_hash, now=now, query=query)
    row.last_checked_at = result.checked_at
    if not result.ok:
        row.last_error = result.error
        # A missing record ends the verification; a failed lookup only skips this scan.
        if result.error == "record_not_found":
            row.status = VerificationStatus.REVOKED
        await session.commit()
        return Recheck(None, row, now, f"tier2_recheck_{result.error}")
    row.last_error = None
    await session.commit()
    if row.verified_at is None:  # a verified row always has it
        return Recheck(None, row, now, "tier2_not_verified")
    grant = Tier2Grant(
        verification_id=row.id,
        domain=row.domain,
        verified_at=row.verified_at,
        expires_at=row.expires_at,
        checked_at=result.checked_at,
        verified_by=result.verified_by or "",
        consent_at=consent_at,
    )
    return Recheck(grant, row, now)
