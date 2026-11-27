"""Basic DNS records, CAA and DNSSEC presence. Tier 1."""

import asyncio
from typing import Any

from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
    normalize_hostname,
)
from app.core.dns import DnsAnswer, DnsStatus
from app.core.messages import message
from app.core.netguard import is_public_ip
from app.models.enums import AssetType, RelationType

# Asked about the investigated name itself.
_NAME_TYPES = ("A", "AAAA", "MX", "TXT")
# Asked about the zone apex (registrable domain).
_APEX_TYPES = ("NS", "SOA", "DS", "DNSKEY")


class DnsCollector(BaseCollector):
    name = "dns"
    namespace = "dns"
    tier = 1
    timeout_s = 12.0

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        fqdn, apex = ctx.target.fqdn, ctx.target.registrable_domain
        queries = [(fqdn, t) for t in _NAME_TYPES] + [(apex, t) for t in _APEX_TYPES]
        *answers, caa = await asyncio.gather(
            *(ctx.dns.query(name, rdtype) for name, rdtype in queries),
            _find_caa(ctx, fqdn, apex),
        )
        by_type: dict[str, DnsAnswer] = {a.rdtype: a for a in answers if isinstance(a, DnsAnswer)}
        assert isinstance(caa, tuple)
        caa_facts, caa_errors = caa

        result = CollectorResult(errors=list(caa_errors))
        for answer in by_type.values():
            if not answer.conclusive:
                result.errors.append(
                    message("dns_lookup_failed", record=answer.rdtype, reason=answer.error)
                )

        name_answers = [by_type[t] for t in _NAME_TYPES]
        exists = _exists(name_answers)
        result.raw = {
            "exists": exists,
            "resolves": _any_present(by_type["A"], by_type["AAAA"]),
            "records": {
                rdtype: {
                    "name": a.name,
                    "status": a.status.value,
                    "values": list(a.records),
                    "ttl": a.ttl,
                }
                for rdtype, a in by_type.items()
            },
            # Absence means nothing for a name that does not exist.
            "caa": caa_facts if exists is not False else {**caa_facts, "present": None},
            "dnssec": _dnssec(by_type["DS"], by_type["DNSKEY"], exists),
        }
        _add_assets(ctx, result, by_type)
        return result


async def _find_caa(
    ctx: InvestigationContext, fqdn: str, apex: str
) -> tuple[dict[str, Any], list[str]]:
    """CAA applies from the closest ancestor that has a record (RFC 8659)."""
    labels = fqdn.split(".")
    depth = len(labels) - len(apex.split("."))
    for name in (".".join(labels[i:]) for i in range(depth + 1)):
        answer = await ctx.dns.query(name, "CAA")
        if not answer.conclusive:
            error = message("dns_lookup_failed", record="CAA", reason=answer.error)
            return {"present": None, "found_at": None, "records": []}, [error]
        if answer.records:
            facts = {"present": True, "found_at": name, "records": list(answer.records)}
            return facts, []
    return {"present": False, "found_at": None, "records": []}, []


def _exists(answers: list[DnsAnswer]) -> bool | None:
    if any(a.status in (DnsStatus.OK, DnsStatus.NO_ANSWER) for a in answers):
        return True
    if any(a.status is DnsStatus.NXDOMAIN for a in answers):
        return False
    return None


def _any_present(*answers: DnsAnswer) -> bool | None:
    if any(a.records for a in answers):
        return True
    return False if all(a.conclusive for a in answers) else None


def _dnssec(ds: DnsAnswer, dnskey: DnsAnswer, exists: bool | None) -> dict[str, Any]:
    """Presence check only; signatures are not validated."""
    ds_present = _any_present(ds)
    dnskey_present = _any_present(dnskey)
    enabled: bool | None
    if exists is False:
        enabled = None
    elif ds_present is False or dnskey_present is False:
        enabled = False
    elif ds_present and dnskey_present:
        enabled = True
    else:
        enabled = None
    return {"enabled": enabled, "ds_present": ds_present, "dnskey_present": dnskey_present}


def _add_assets(
    ctx: InvestigationContext, result: CollectorResult, by_type: dict[str, DnsAnswer]
) -> None:
    root = ctx.root_asset(result)
    apex = AssetRef(type=AssetType.DOMAIN, value=ctx.target.registrable_domain)

    for rdtype, version in (("A", 4), ("AAAA", 6)):
        for address in by_type[rdtype].records:
            ip = AssetIn(
                type=AssetType.IP,
                value=address,
                attributes={"version": version, "public": is_public_ip(address)},
            )
            result.add_child(root, ip, RelationType.RESOLVES_TO)

    for record in by_type["MX"].records:
        priority, _, host = record.partition(" ")
        if not normalize_hostname(host):
            continue  # Null MX (RFC 7505): "0 ."
        mx = AssetIn(type=AssetType.MX, value=host, attributes={"priority": int(priority)})
        result.link(mx, root, RelationType.MX_OF)

    for host in by_type["NS"].records:
        result.link(AssetIn(type=AssetType.NS, value=host), apex, RelationType.NS_OF)

    for text in by_type["TXT"].records:
        if text:
            result.link(AssetIn(type=AssetType.TXT, value=text), root, RelationType.TXT_OF)
