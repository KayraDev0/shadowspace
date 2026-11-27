"""Subdomain takeover candidates. Tier 1: DNS queries only, no HTTP requests.

A CNAME that ends at a third party and points nowhere is "dangling". Provider error
pages are matched only against responses `http_collector` already received. Nothing is
registered, claimed or otherwise verified: every result is a candidate.
"""

import asyncio
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.analyzers.risk_engine import RULES_DIR
from app.collectors.base import AssetIn, BaseCollector, CollectorResult, InvestigationContext
from app.collectors.http_collector import HttpCollector, Observation
from app.collectors.subdomain_dns_collector import resolve_name
from app.collectors.subdomain_facts import NameConfidence, SubdomainStatus, is_third_party
from app.core.dns import DnsStatus
from app.core.messages import message
from app.core.tiers import Tier
from app.models.enums import AssetType

SERVICES_FILE = RULES_DIR / "takeover" / "services.yaml"


class Service(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: str
    cname: str
    fingerprints: list[str] = Field(default_factory=list)
    requires_nxdomain: bool
    status: Literal["vulnerable", "edge_case", "not_vulnerable"]

    @field_validator("cname")
    @classmethod
    def _anchored(cls, value: str) -> str:
        # An unanchored pattern would match look-alike domains.
        if not value.startswith(r"\.") or not value.endswith("$"):
            raise ValueError("cname pattern must start with \\. and end with $")
        re.compile(value)
        return value

    @model_validator(mode="after")
    def _has_a_signal(self) -> "Service":
        if not self.requires_nxdomain and not self.fingerprints:
            raise ValueError(f"{self.service}: needs fingerprints or requires_nxdomain")
        return self


class State(StrEnum):
    # Dangling, and the service lets others register the name again.
    CLAIMABLE = "claimable"
    DANGLING = "dangling"
    # The provider says there is nothing there, but the name still exists.
    FINGERPRINT = "fingerprint"


@lru_cache
def default_services() -> tuple[Service, ...]:
    entries = yaml.safe_load(SERVICES_FILE.read_text(encoding="utf-8"))
    return tuple(Service.model_validate(entry) for entry in entries)


@dataclass(frozen=True)
class Candidate:
    name: str
    asset_type: AssetType
    chain: tuple[str, ...]
    has_addresses: bool
    wildcard: bool = False


def match_service(chain: Sequence[str]) -> tuple[Service, str] | None:
    for target in chain:
        for service in default_services():
            if re.search(service.cname, target):
                return service, target
    return None


def classify(candidate: Candidate, nxdomain: bool, bodies: Sequence[str]) -> dict[str, Any] | None:
    """`nxdomain`: the end of the chain does not exist."""
    matched = match_service(candidate.chain)
    service, target = matched if matched else (None, candidate.chain[-1])
    if nxdomain:
        claimable = service is not None and service.status == "vulnerable"
        state = State.CLAIMABLE if claimable else State.DANGLING
        evidence = "nxdomain"
    else:
        if service is None or service.requires_nxdomain or service.status == "not_vulnerable":
            return None
        found = next((f for f in service.fingerprints if any(f in body for body in bodies)), None)
        if found is None:
            return None
        state, evidence = State.FINGERPRINT, found
    return {
        "host": candidate.name,
        "state": state.value,
        # For a dangling chain the broken end matters, not the hop that named the service.
        "target": candidate.chain[-1] if nxdomain else target,
        "chain": list(candidate.chain),
        "service": service.service if service else None,
        "service_status": service.status if service else None,
        "evidence": evidence,
    }


class TakeoverAnalyzer(BaseCollector):
    name = "takeover"
    namespace = "takeover"
    tier = Tier.LIGHT
    timeout_s = 90.0
    depends_on = ("subdomain_dns",)
    after = ("http",)

    def __init__(self, budget_s: float | None = None) -> None:
        self._budget_s = self.timeout_s - 10 if budget_s is None else budget_s

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        result = CollectorResult()
        names = _names(ctx.results.get("subdomain_dns"))
        fqdn = ctx.target.fqdn
        root = await resolve_name(ctx, fqdn)
        if root.addresses or root.chain:
            names[fqdn] = Candidate(fqdn, AssetType.DOMAIN, root.chain, bool(root.addresses))

        apex = ctx.target.registrable_domain
        upstream = ctx.results.get(HttpCollector.name)
        observations: Sequence[Observation] = (
            upstream.artifacts.get("observations", ()) if upstream else ()
        )
        bodies: dict[str, list[str]] = {}
        for page in observations:
            bodies.setdefault(page.host, []).append(page.snippet)

        candidates = []
        wildcard_targets: set[str] = set()
        # Names with a fetched page first: only they can match a provider's error page.
        for candidate in sorted(names.values(), key=lambda c: (c.name not in bodies, c.name)):
            if not candidate.chain or not any(is_third_party(t, apex) for t in candidate.chain):
                continue
            if candidate.wildcard:
                # One name stands for the unfetched ones a wildcard sends to the same place.
                if candidate.chain[-1] in wildcard_targets and candidate.name not in bodies:
                    continue
                wildcard_targets.add(candidate.chain[-1])
            candidates.append(candidate)

        found: dict[str, dict[str, Any]] = {}
        unknown = 0
        checked = 0

        async def examine(candidate: Candidate) -> None:
            nonlocal unknown, checked
            nxdomain = False
            end = candidate.chain[-1]
            # A dead end inside the own zone cannot be claimed by anyone else.
            if not candidate.has_addresses and is_third_party(end, apex):
                answer = await ctx.dns.query(end, "A")
                nxdomain = answer.status is DnsStatus.NXDOMAIN
                if not answer.conclusive:
                    unknown += 1
            entry = classify(candidate, nxdomain, bodies.get(candidate.name, []))
            checked += 1
            if entry:
                found[candidate.name] = entry

        try:
            async with asyncio.timeout(self._budget_s) as budget, asyncio.TaskGroup() as group:
                for candidate in candidates:
                    group.create_task(examine(candidate))
        except TimeoutError:
            if not budget.expired():
                raise
            result.warnings.append(
                message("lookup_incomplete", checked=checked, total=len(candidates))
            )
        if unknown:
            result.warnings.append(message("takeover_dns_failures", count=unknown))

        entries = [found[name] for name in sorted(found)]
        result.raw = build_facts(len(names), checked, entries)
        for entry in entries:
            summary = {key: entry[key] for key in ("state", "service", "target")}
            result.assets.append(
                AssetIn(
                    type=names[entry["host"]].asset_type,
                    value=entry["host"],
                    attributes={"takeover": summary},
                )
            )
        await ctx.report({"found": len(entries)}, 1.0)
        return result


def _names(verification: CollectorResult | None) -> dict[str, Candidate]:
    names: dict[str, Candidate] = {}
    for asset in verification.assets if verification else ():
        attributes = asset.attributes
        if asset.type is not AssetType.SUBDOMAIN:
            continue
        if attributes.get("confidence") != NameConfidence.HIGH:
            continue
        names[asset.value] = Candidate(
            asset.value,
            AssetType.SUBDOMAIN,
            tuple(attributes.get("cname_chain", ())),
            bool(attributes.get("a") or attributes.get("aaaa")),
            wildcard=attributes.get("status") == SubdomainStatus.WILDCARD,
        )
    return names


def build_facts(examined: int, third_party: int, entries: list[dict[str, Any]]) -> dict[str, Any]:
    facts: dict[str, Any] = {
        # Names whose records were looked at; None when there were none to look at.
        "checked": examined or None,
        "third_party": third_party,
    }
    for state in State:
        names = [e for e in entries if e["state"] == state]
        facts[state.value] = {"count": len(names), "names": names}
    return facts
