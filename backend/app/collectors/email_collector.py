"""SPF, DMARC, DKIM, MTA-STS and TLS-RPT from DNS. Tier 1."""

import asyncio
from collections.abc import Callable
from typing import Any

from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
    normalize_hostname,
)
from app.collectors.email_parsing import (
    DMARC_POLICIES,
    LOOKUP_MECHANISMS,
    Spf,
    has_version,
    is_spf,
    parse_spf,
    parse_tags,
    split_uris,
)
from app.core.dns import DnsAnswer, DnsClient, DnsStatus
from app.core.messages import message
from app.models.enums import AssetType, RelationType

DKIM_SELECTORS = (
    "google",
    "selector1",
    "selector2",
    "k1",
    "k2",
    "default",
    "s1",
    "s2",
    "dkim",
    "mail",
    "smtp",
)
SPF_LOOKUP_LIMIT = 10
# Stop expanding well past the limit so hostile include trees stay cheap.
_SPF_EXPANSION_CAP = 30


class EmailCollector(BaseCollector):
    name = "email"
    namespace = "email"
    tier = 1
    timeout_s = 15.0

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        name = ctx.target.fqdn
        errors: list[str] = []
        spf, mx, dmarc, dkim, mta_sts, tls_rpt = await asyncio.gather(
            _spf(ctx.dns, name, errors),
            _mx(ctx.dns, name, errors),
            _dmarc(ctx.dns, name, ctx.target.registrable_domain, errors),
            _dkim(ctx.dns, name, errors),
            _tagged_txt(ctx.dns, f"_mta-sts.{name}", "STSv1", "MTA-STS", errors),
            _tagged_txt(ctx.dns, f"_smtp._tls.{name}", "TLSRPTv1", "TLS-RPT", errors),
        )
        if mx.pop("nxdomain", False):
            errors.append(message("domain_not_found"))
            result = CollectorResult(errors=errors, raw=_not_applicable())
            ctx.root_asset(result)
            return result
        result = CollectorResult(
            errors=errors,
            raw={
                "spf": spf,
                "mx": mx,
                "dmarc": dmarc,
                "dkim": dkim,
                "mta_sts": mta_sts,
                "tls_rpt": tls_rpt,
            },
        )
        _add_assets(ctx.root_asset(result), result)
        return result


async def _txt(
    dns: DnsClient, name: str, label: str, errors: list[str], matches: Callable[[str], bool]
) -> list[str] | None:
    """Matching TXT records at `name`; None when the lookup was inconclusive."""
    answer = await dns.query(name, "TXT")
    if not answer.conclusive:
        errors.append(message("dns_lookup_failed", record=label, reason=answer.error))
        return None
    return [record for record in answer.records if matches(record)]


# --- SPF -------------------------------------------------------------------


class _LookupCounter:
    """Counts DNS-querying terms across include/redirect chains (RFC 7208 §4.6.4)."""

    def __init__(self, dns: DnsClient) -> None:
        self._dns = dns
        self.count = 0
        self.complete = True
        self.problems: list[str] = []

    async def walk(self, spf: Spf, chain: tuple[str, ...]) -> str | None:
        """Count `spf` and return the `all` qualifier that finally applies."""
        targets: list[str] = []
        for term in spf.terms:
            if term.mechanism in LOOKUP_MECHANISMS:
                self.count += 1
                if term.mechanism == "include" and term.value:
                    targets.append(term.value)
        own_all = spf.all_qualifier
        redirect = spf.redirect if own_all is None else None
        if redirect:
            self.count += 1

        await asyncio.gather(*(self._expand(target, chain) for target in targets))
        if redirect:
            return await self._expand(redirect, chain)
        return own_all

    async def _expand(self, target: str, chain: tuple[str, ...]) -> str | None:
        target = normalize_hostname(target)
        if "%" in target:
            self._incomplete(f"{target}: macros are not expanded")
            return None
        if target in chain:
            self._incomplete(f"{target}: include loop")
            return None
        if self.count > _SPF_EXPANSION_CAP:
            self.complete = False
            return None
        answer = await self._dns.query(target, "TXT")
        records = [r for r in answer.records if is_spf(r)]
        if len(records) != 1:
            reason = "lookup failed" if not answer.conclusive else f"{len(records)} SPF records"
            self._incomplete(f"{target}: {reason}")
            return None
        return await self.walk(parse_spf(records[0]), (*chain, target))

    def _incomplete(self, problem: str) -> None:
        self.complete = False
        self.problems.append(problem)


async def _spf(dns: DnsClient, name: str, errors: list[str]) -> dict[str, Any]:
    records = await _txt(dns, name, "SPF", errors, is_spf)
    facts: dict[str, Any] = {
        "present": None if records is None else bool(records),
        "record_count": None if records is None else len(records),
        "records": records or [],
        "record": None,
        "all": None,
        # True only when exactly one record ends in -all; None means we could not tell.
        "strict": None if records is None else False,
        "lookup_count": None,
        "lookup_complete": None,
        "problems": [],
    }
    # With several records receivers return permerror, so none of them is evaluated.
    if records and len(records) == 1:
        counter = _LookupCounter(dns)
        effective_all = await counter.walk(parse_spf(records[0]), (name,))
        strict: bool | None = effective_all == "-all"
        if effective_all is None and not counter.complete and parse_spf(records[0]).redirect:
            strict = None  # the redirect target that decides `all` could not be read
        facts.update(
            record=records[0],
            all=effective_all,
            strict=strict,
            lookup_count=counter.count,
            lookup_complete=counter.complete,
            problems=counter.problems,
        )
    return facts


# --- MX --------------------------------------------------------------------


async def _mx(dns: DnsClient, name: str, errors: list[str]) -> dict[str, Any]:
    answer = await dns.query(name, "MX")
    if not answer.conclusive:
        errors.append(message("dns_lookup_failed", record="MX", reason=answer.error))
        return {"present": None, "null_mx": None, "accepts_mail": None, "hosts": []}
    hosts = [normalize_hostname(record.partition(" ")[2]) for record in answer.records]
    if answer.status is DnsStatus.NXDOMAIN:
        return {"nxdomain": True}
    null_mx = bool(answer.records) and not any(hosts)
    return {
        "present": bool(answer.records),
        "null_mx": null_mx,
        "accepts_mail": bool(answer.records) and not null_mx,
        "hosts": [host for host in hosts if host],
    }


# --- DMARC -----------------------------------------------------------------


def _is_dmarc(record: str) -> bool:
    return has_version(record, "DMARC1")


async def _dmarc(
    dns: DnsClient, name: str, organizational: str, errors: list[str]
) -> dict[str, Any]:
    found_at = f"_dmarc.{name}"
    records = await _txt(dns, found_at, "DMARC", errors, _is_dmarc)
    inherited = False
    if records == [] and name != organizational:
        # RFC 7489 §6.6.3: fall back to the organizational domain.
        found_at, inherited = f"_dmarc.{organizational}", True
        records = await _txt(dns, found_at, "DMARC", errors, _is_dmarc)

    facts: dict[str, Any] = {
        "present": None if records is None else bool(records),
        "valid": None,
        # True only for a valid record with policy `reject`.
        "rejects": None if records is None else False,
        "record_count": None if records is None else len(records),
        "records": records or [],
        "found_at": found_at if records else None,
        "inherited": inherited and bool(records),
        "policy": None,
        "p": None,
        "sp": None,
        "pct": None,
        "rua": [],
        "ruf": [],
    }
    if records is None:
        return facts
    if len(records) != 1:
        facts["valid"] = False
        return facts

    tags = parse_tags(records[0])
    p = tags.get("p", "").lower() or None
    sp = tags.get("sp", "").lower() or None
    policy = sp if inherited and sp else p
    pct = tags.get("pct", "100")
    valid = policy in DMARC_POLICIES
    facts.update(
        valid=valid,
        policy=policy if valid else None,
        rejects=policy == "reject",
        p=p,
        sp=sp,
        pct=int(pct) if pct.isdigit() and len(pct) <= 3 else None,
        rua=split_uris(tags.get("rua")),
        ruf=split_uris(tags.get("ruf")),
    )
    return facts


# --- DKIM ------------------------------------------------------------------


async def _dkim(dns: DnsClient, name: str, errors: list[str]) -> dict[str, Any]:
    """Try every common selector. Not finding one does not prove DKIM is unused."""
    answers: list[DnsAnswer] = await asyncio.gather(
        *(dns.query(f"{selector}._domainkey.{name}", "TXT") for selector in DKIM_SELECTORS)
    )
    selectors: list[dict[str, Any]] = []
    failed: list[str] = []
    for selector, answer in zip(DKIM_SELECTORS, answers, strict=True):
        if not answer.conclusive:
            failed.append(selector)
            continue
        for record in answer.records:
            tags = parse_tags(record)
            # Require a key tag so wildcard TXT records are not mistaken for keys.
            if "p" in tags and tags.get("v", "DKIM1").upper() == "DKIM1":
                selectors.append({"selector": selector, "record": record, "revoked": not tags["p"]})
    if failed:
        errors.append(message("dkim_lookup_failed", selectors=", ".join(failed)))

    active = any(not s["revoked"] for s in selectors)
    return {
        "found": True if active else (None if failed else False),
        "selectors": selectors,
        "checked": list(DKIM_SELECTORS),
        "failed": failed,
    }


# --- MTA-STS / TLS-RPT -----------------------------------------------------


async def _tagged_txt(
    dns: DnsClient, name: str, version: str, label: str, errors: list[str]
) -> dict[str, Any]:
    records = await _txt(dns, name, label, errors, lambda r: has_version(r, version))
    return {
        "present": None if records is None else bool(records),
        "records": records or [],
        "tags": parse_tags(records[0]) if records else {},
    }


def _not_applicable() -> dict[str, Any]:
    """Facts for a name that does not exist: everything unknown, nothing "missing"."""
    return {key: {} for key in ("spf", "mx", "dmarc", "dkim", "mta_sts", "tls_rpt")}


# --- assets ----------------------------------------------------------------


def _add_assets(root: AssetRef, result: CollectorResult) -> None:
    raw = result.raw
    found: list[tuple[str, str]] = [("spf", record) for record in raw["spf"]["records"]]
    found += [("dmarc", record) for record in raw["dmarc"]["records"]]
    found += [("dkim", item["record"]) for item in raw["dkim"]["selectors"]]
    found += [(key, r) for key in ("mta_sts", "tls_rpt") for r in raw[key]["records"]]
    for purpose, record in found:
        asset = AssetIn(type=AssetType.TXT, value=record, attributes={"purpose": purpose})
        result.link(asset, root, RelationType.TXT_OF)
    for host in raw["mx"]["hosts"]:
        result.link(AssetIn(type=AssetType.MX, value=host), root, RelationType.MX_OF)
