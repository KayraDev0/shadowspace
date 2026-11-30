"""Domain ownership verification (DNS TXT) and Tier 2 eligibility."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select

from app.api.deps import AppSettings, Session
from app.core.tier2 import NameserverLocator
from app.core.validation import DomainTarget, DomainValidationError, validate_domain
from app.core.wordlists import WordlistError, bruteforce_wordlist
from app.models import DomainVerification, Investigation
from app.models.enums import InvestigationStatus
from app.schemas.verification import (
    Tier2Eligibility,
    Tier2Estimate,
    VerificationCreate,
    VerificationCreated,
    VerificationList,
    VerificationOut,
)
from app.services import verification
from app.services.context import tier2_limits_from

router = APIRouter(prefix="/api/verifications", tags=["verifications"])

# Wildcard probes per zone, zones probed by the permutation step, nameservers tried.
_WILDCARD_PROBES = 3
_PERMUTATION_ZONES = 20
_MAX_NAMESERVERS = 8
METHODS = ["dns_bruteforce", "permutation", "axfr"]


def get_nameservers(request: Request) -> NameserverLocator:
    locator: NameserverLocator = request.app.state.nameservers
    return locator


Nameservers = Annotated[NameserverLocator, Depends(get_nameservers)]


def _target(domain: str) -> DomainTarget:
    try:
        return validate_domain(domain)
    except DomainValidationError as exc:
        detail = {"code": exc.code.value, "message": "invalid domain"}
        raise HTTPException(status_code=422, detail=detail) from exc


def _out(row: DomainVerification) -> VerificationOut:
    return VerificationOut.model_validate(
        {
            **{c: getattr(row, c) for c in VerificationOut.model_fields if hasattr(row, c)},
            "record_name": verification.challenge_name(row.domain),
        }
    )


def _error(exc: verification.VerificationError) -> HTTPException:
    status = 404 if exc.code == "verification_not_found" else 409
    return HTTPException(status_code=status, detail={"code": exc.code, "message": exc.code})


@router.post("", status_code=201, response_model=VerificationCreated)
async def create_verification(body: VerificationCreate, session: Session) -> VerificationCreated:
    """A new token; replaces an earlier token or verification of the same name."""
    created = await verification.create(session, _target(body.domain))
    return VerificationCreated(
        **_out(created.verification).model_dump(),
        record_value=verification.record_value(created.token),
        token=created.token,
    )


@router.get("", response_model=VerificationList)
async def list_verifications(session: Session) -> VerificationList:
    return VerificationList(items=[_out(row) for row in await verification.list_all(session)])


@router.get("/eligibility", response_model=Tier2Eligibility)
async def tier2_eligibility(
    session: Session, settings: AppSettings, domain: Annotated[str, Query(max_length=1000)]
) -> Tier2Eligibility:
    """Whether a Tier 2 scan of `domain` can be started now (checked again at start)."""
    target = _target(domain)
    found = await verification.eligibility(session, target)
    busy = (
        await session.scalar(
            select(Investigation.id)
            .where(
                Investigation.registrable_domain == target.registrable_domain,
                Investigation.allowed_tier == 2,
                Investigation.status.in_(
                    (InvestigationStatus.PENDING, InvestigationStatus.RUNNING)
                ),
            )
            .limit(1)
        )
        is not None
    )
    required = settings.tier2_require_verification
    # Without the requirement Tier 2 is always possible; a verification is only shown.
    eligible = found.eligible or not required
    return Tier2Eligibility(
        domain=target.fqdn,
        eligible=eligible,
        reason=found.reason if required else None,
        verification=_out(found.verification) if found.verification else None,
        estimate=estimate(settings) if eligible else None,
        busy=busy,
        verification_required=required,
        verified=found.eligible,
    )


def estimate(settings: AppSettings) -> Tier2Estimate | None:
    limits = tier2_limits_from(settings)
    try:
        wordlist = bruteforce_wordlist(
            str(settings.tier2_wordlist) if settings.tier2_wordlist else None
        )
    except WordlistError:
        return None
    planned = (
        len(wordlist.labels)
        + _WILDCARD_PROBES * (1 + _PERMUTATION_ZONES)
        + limits.max_permutations
        + _MAX_NAMESERVERS
    )
    planned = min(planned, limits.max_queries)
    return Tier2Estimate(
        max_queries=limits.max_queries,
        planned_queries=planned,
        qps=limits.qps,
        estimated_seconds=round(min(planned / limits.qps, limits.time_budget_s)),
        time_budget_s=limits.time_budget_s,
        max_permutations=limits.max_permutations,
        wordlist_name=wordlist.name,
        wordlist_source=wordlist.source,
        wordlist_labels=len(wordlist.labels),
        methods=METHODS,
    )


@router.get("/{domain}", response_model=VerificationOut)
async def read_verification(domain: str, session: Session) -> VerificationOut:
    row = await verification.get(session, _target(domain).fqdn)
    if row is None:
        raise _error(verification.VerificationError("verification_not_found"))
    return _out(row)


@router.post("/{domain}/verify", response_model=VerificationOut)
async def verify_domain(domain: str, session: Session, nameservers: Nameservers) -> VerificationOut:
    """Read the TXT record from the zone's authoritative nameservers."""
    try:
        row = await verification.verify(session, nameservers, _target(domain).fqdn)
    except verification.VerificationError as exc:
        raise _error(exc) from exc
    return _out(row)


@router.post("/{domain}/revoke", response_model=VerificationOut)
async def revoke_verification(domain: str, session: Session) -> VerificationOut:
    try:
        row = await verification.revoke(session, _target(domain).fqdn)
    except verification.VerificationError as exc:
        raise _error(exc) from exc
    return _out(row)
