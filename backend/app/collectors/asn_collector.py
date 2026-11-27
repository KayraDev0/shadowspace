"""Which network announces each address, from Team Cymru's DNS service. Tier 0.

Only TXT queries inside `asn.cymru.com` are made; the passive scope refuses anything
else. https://www.team-cymru.com/ip-asn-mapping
"""

import asyncio
import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict

from app.analyzers.risk_engine import RULES_DIR
from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
)
from app.collectors.targets_collector import known_addresses, listed_names
from app.core.messages import message
from app.core.tiers import Tier
from app.models.enums import AssetType, RelationType

PROVIDERS_FILE = RULES_DIR / "network" / "providers.yaml"
_ZONE = "asn.cymru.com"
_MAX_TEXT = 200
# Connections at a time to an address of a listed CDN or cloud network; one otherwise.
PROVIDER_CONCURRENCY = 3


class Provider(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Literal["cdn", "cloud"]
    asns: list[int]


@lru_cache
def providers() -> dict[int, Provider]:
    entries = yaml.safe_load(PROVIDERS_FILE.read_text(encoding="utf-8"))
    return {asn: p for p in map(Provider.model_validate, entries) for asn in p.asns}


@dataclass(frozen=True)
class Origin:
    asn: int
    prefix: str
    country: str | None


def origin_query(address: str) -> str:
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        labels = reversed(address.split("."))
        return f"{'.'.join(labels)}.origin.{_ZONE}"
    nibbles = reversed(ip.exploded.replace(":", ""))
    return f"{'.'.join(nibbles)}.origin6.{_ZONE}"


def parse_origin(records: tuple[str, ...]) -> Origin | None:
    """`13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11`; the most specific prefix wins."""
    found: list[tuple[int, Origin]] = []
    for record in records:
        fields = [f.strip() for f in record.split("|")]
        if len(fields) < 3:
            continue
        numbers = fields[0].split()
        length = fields[1].rpartition("/")[2]
        if numbers and numbers[0].isdigit() and length.isdigit():
            origin = Origin(int(numbers[0]), fields[1][:50], fields[2][:2] or None)
            found.append((int(length), origin))
    return max(found, key=lambda item: item[0])[1] if found else None


def parse_organization(records: tuple[str, ...]) -> str | None:
    """`13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US`"""
    for record in records:
        fields = record.split("|")
        if len(fields) >= 5:
            return fields[4].strip()[:_MAX_TEXT] or None
    return None


class AsnCollector(BaseCollector):
    name = "asn"
    namespace = "asn"
    category = "exposure"
    tier = Tier.PASSIVE
    timeout_s = 60.0
    depends_on = ("targets",)

    def __init__(self, budget_s: float | None = None) -> None:
        self._budget_s = self.timeout_s - 10 if budget_s is None else budget_s

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        known = known_addresses(ctx)
        origins: dict[str, Origin] = {}
        names: dict[int, asyncio.Task[str | None]] = {}
        failures = 0
        looked_up = 0

        async def organization(asn: int) -> str | None:
            answer = await ctx.dns.query(f"AS{asn}.{_ZONE}", "TXT")
            return parse_organization(answer.records)

        async def lookup(address: str) -> None:
            nonlocal failures, looked_up
            answer = await ctx.dns.query(origin_query(address), "TXT")
            looked_up += 1
            if not answer.conclusive:
                failures += 1
            elif origin := parse_origin(answer.records):
                if origin.asn not in names:
                    names[origin.asn] = asyncio.create_task(organization(origin.asn))
                await asyncio.shield(names[origin.asn])
                origins[address] = origin

        result = CollectorResult()
        try:
            async with asyncio.timeout(self._budget_s) as budget, asyncio.TaskGroup() as group:
                for address in known:
                    group.create_task(lookup(address))
        except TimeoutError:
            if not budget.expired():
                raise
            result.warnings.append(
                message("lookup_incomplete", checked=looked_up, total=len(known))
            )
        finally:
            for task in names.values():
                task.cancel()
        if failures:
            target = result.errors if failures == looked_up else result.warnings
            target.append(message("asn_failures", count=failures))

        records = []
        for address, hosts in known.items():
            if address not in origins:
                continue
            origin = origins[address]
            provider = providers().get(origin.asn)
            records.append(
                {
                    "ip": address,
                    **listed_names(hosts),
                    "asn": origin.asn,
                    "prefix": origin.prefix,
                    "country": origin.country,
                    "organization": names[origin.asn].result(),
                    "provider": provider.name if provider else None,
                    "provider_kind": provider.kind if provider else None,
                }
            )
        for record in records:
            if record["provider_kind"]:
                ctx.gate.allow(record["ip"], PROVIDER_CONCURRENCY)
        result.raw = build_facts(records, known)
        _add_assets(result, records)
        await ctx.report({"found": len(records)}, 1.0)
        return result


def build_facts(records: list[dict[str, Any]], known: dict[str, tuple[str, ...]]) -> dict[str, Any]:
    by_ip = {r["ip"]: r for r in records}
    host_addresses: dict[str, list[str]] = {}
    for address, hosts in known.items():
        for host in hosts:
            host_addresses.setdefault(host, []).append(address)

    def kind(address: str) -> str | None:
        record = by_ip.get(address)
        return None if record is None else record["provider_kind"] or "other"

    behind_cdn = sorted(
        host
        for host, addresses in host_addresses.items()
        if all(kind(a) == "cdn" for a in addresses)
    )
    # Only meaningful when the domain does use a CDN: otherwise every address is "direct".
    exposed = [
        {
            "host": host,
            "ip": address,
            "asn": by_ip[address]["asn"],
            "organization": by_ip[address]["organization"],
        }
        for host, addresses in sorted(host_addresses.items())
        for address in addresses
        if behind_cdn and kind(address) == "other"
    ]
    return {
        "checked": len(records) or None,
        "addresses": records,
        "cdn_hosts": behind_cdn,
        "exposed_origin": {"count": len(exposed), "names": exposed},
    }


def _add_assets(result: CollectorResult, records: list[dict[str, Any]]) -> None:
    for record in records:
        attributes = {
            key: record[key]
            for key in ("asn", "organization", "country", "provider", "provider_kind")
        }
        ip = AssetIn(type=AssetType.IP, value=record["ip"], attributes=attributes)
        result.assets.append(ip)
        network = AssetIn(
            type=AssetType.ASN,
            value=f"AS{record['asn']}",
            attributes={"organization": record["organization"]},
        )
        result.add_child(
            AssetRef(type=AssetType.IP, value=ip.value), network, RelationType.ANNOUNCED_BY
        )
