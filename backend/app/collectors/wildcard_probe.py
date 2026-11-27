"""Examines the weakly sourced names of wildcards until they stop being worth it. Tier 1.

On a site with a wildcard certificate such names never reach the certificate logs, so the
web archive is often the only source. Each name gets the same single TLS handshake and
HTTP requests as any other host (`tls` and `http` reuse them), and its answer is compared
with the one of the wildcard's representative. After several default answers in a row the
remaining names of that wildcard are not contacted.
"""

import asyncio
import hashlib
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.collectors.base import AssetIn, BaseCollector, CollectorResult, InvestigationContext
from app.collectors.http_collector import (
    Chain,
    Fetcher,
    HostReport,
    HttpCollector,
    Stop,
    visit,
)
from app.collectors.targets_collector import Contact, Host, WildcardGroup, selected_hosts
from app.collectors.tls_collector import TlsCollector, TlsStatus
from app.collectors.wildcard_data import PROBE_NAME, ProbeData
from app.core.tiers import Tier

# Default answers in a row after which a wildcard's remaining names are left alone.
STOP_AFTER = 5
# Parts of a page that change from one request to the next.
_VOLATILE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\b[0-9a-f]{16,}\b|\d{6,}")


# A request that broke off: it may well succeed another time, so it says nothing about the site.
_BROKEN_OFF = frozenset({Stop.ERROR, Stop.NO_ANSWER, Stop.BUDGET})


class Verdict(StrEnum):
    REPRESENTATIVE = "representative"
    DEFAULT = "default_response"
    SEPARATE = "separate_vhost"
    # Nothing to compare: the answer of this name or of the representative is incomplete.
    UNJUDGED = "unjudged"
    NOT_CONTACTED = "not_contacted"


def _normalize(text: str, host: str) -> str:
    """So that a default page naming the requested host still looks the same."""
    text = text.lower().replace(host.lower(), "{host}")
    return " ".join(_VOLATILE.sub("#", text).split())


def _side(chain: Chain, host: str) -> tuple[Any, ...]:
    return (
        chain.stop,
        *(
            (
                response.status,
                _normalize(response.headers.get("location", ""), host),
                hashlib.sha256(_normalize(response.snippet, host).encode()).hexdigest(),
            )
            for response in chain.responses
        ),
    )


def fingerprint(tls: dict[str, Any], report: HostReport) -> tuple[Any, ...] | None:
    """Certificate, status codes and normalised bodies.

    None when the answer is incomplete or nothing answered: a dropped connection must not
    look like a different site.
    """
    answered = tls["status"] == TlsStatus.OK
    if not (answered or report.http.responses or report.https.responses):
        return None
    if (
        tls["status"] == TlsStatus.UNREACHABLE
        or tls.get("incomplete")
        or _BROKEN_OFF.intersection((report.http.stop, report.https.stop))
    ):
        return None
    certificate = tls["certificate"]["sha256"] if answered else None
    return (
        tls["status"],
        certificate,
        _side(report.http, report.host),
        _side(report.https, report.host),
    )


@dataclass
class _State:
    tls: dict[str, dict[str, Any]] = field(default_factory=dict)
    reports: dict[str, HostReport] = field(default_factory=dict)
    verdicts: dict[str, Verdict] = field(default_factory=dict)
    stopped: set[str] = field(default_factory=set)


class WildcardProbe(BaseCollector):
    name = PROBE_NAME
    namespace = "wildcard"
    category = "web"
    tier = Tier.LIGHT
    timeout_s = 300.0
    depends_on = ("targets",)
    after = ("asn",)

    def __init__(
        self, tls: TlsCollector, http: HttpCollector, budget_s: float | None = None
    ) -> None:
        self._tls = tls
        self._http = http
        # Names not reached in time are examined by `tls` and `http` like any other.
        self._budget_s = self.timeout_s - 15 if budget_s is None else budget_s

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        targets = ctx.results["targets"]
        groups: tuple[WildcardGroup, ...] = targets.artifacts.get("wildcard_groups", ())
        if ctx.inspect is None or ctx.target_resolve is None or not groups:
            return CollectorResult(raw=build_facts(groups, {}, set()))
        hosts = {h.name: h for h in selected_hosts(ctx)}
        trust = await self._tls.load_trust()
        fetcher = Fetcher(ctx.inspect, ctx.target.registrable_domain, ctx.ports)
        state = _State()
        total = sum(1 + len(group.members) for group in groups)

        async def look(host: Host) -> tuple[Any, ...] | None:
            state.tls[host.name] = await self._tls.check(ctx, host, trust)
            state.reports[host.name] = await visit(fetcher, host.name)
            await ctx.report(
                {"total": total, "checked": len(state.reports)}, len(state.reports) / total
            )
            return fingerprint(state.tls[host.name], state.reports[host.name])

        try:
            async with asyncio.timeout(self._budget_s) as budget, asyncio.TaskGroup() as group:
                for item in groups:
                    group.create_task(_probe(ctx, item, hosts, look, state))
        except TimeoutError:
            if not budget.expired():
                fetcher.cancel()
                raise
        except BaseException:
            fetcher.cancel()
            raise

        dropped = {n for n, v in state.verdicts.items() if v is Verdict.NOT_CONTACTED}
        result = CollectorResult(raw=build_facts(groups, state.verdicts, state.stopped))
        result.artifacts = {
            "data": ProbeData(
                state.tls,
                state.reports,
                fetcher,
                frozenset(n for n, v in state.verdicts.items() if v is Verdict.DEFAULT),
                frozenset(dropped),
            )
        }
        for item in groups:
            for name in (item.representative, *item.members):
                if name not in state.verdicts:
                    continue
                attributes: dict[str, Any] = {
                    "wildcard_probe": {
                        "verdict": state.verdicts[name].value,
                        "zone": item.zone,
                        "representative": item.representative,
                    }
                }
                if name in dropped:
                    attributes["contact"] = Contact.WILDCARD_SKIPPED.value
                asset = AssetIn(type=hosts[name].asset_type, value=name, attributes=attributes)
                result.assets.append(asset)
        return result


async def _probe(
    ctx: InvestigationContext,
    group: WildcardGroup,
    hosts: dict[str, Host],
    look: Callable[[Host], Awaitable[tuple[Any, ...] | None]],
    state: _State,
) -> None:
    representative = hosts[group.representative]
    baseline = await look(representative)
    state.verdicts[representative.name] = Verdict.REPRESENTATIVE
    # As many at a time as the address may be asked; they are still judged in order, so a
    # stop may come after at most that many minus one further names.
    streak = 0
    start = 0
    while start < len(group.members):
        # Looked up each time: the address may have been slowed down meanwhile.
        size = min(ctx.gate.limit(address) for address in representative.addresses)
        batch = group.members[start : start + size]
        start += len(batch)
        answers = await asyncio.gather(*(look(hosts[name]) for name in batch))
        for name, answer in zip(batch, answers, strict=True):
            if baseline is None or answer is None:
                verdict = Verdict.UNJUDGED
            else:
                verdict = Verdict.DEFAULT if answer == baseline else Verdict.SEPARATE
            state.verdicts[name] = verdict
            streak = streak + 1 if verdict is Verdict.DEFAULT else 0
            if streak >= STOP_AFTER:
                state.stopped.add(group.zone)
        if group.zone in state.stopped:
            for name in group.members[start:]:
                state.verdicts[name] = Verdict.NOT_CONTACTED
            return


def build_facts(
    groups: Sequence[WildcardGroup], verdicts: dict[str, Verdict], stopped: set[str]
) -> dict[str, Any]:
    zones = []
    for group in groups:
        by_verdict = {
            verdict.value: [n for n in group.members if verdicts.get(n) is verdict]
            for verdict in Verdict
            if verdict is not Verdict.REPRESENTATIVE
        }
        zones.append(
            {
                "zone": group.zone,
                "representative": group.representative,
                "stopped": group.zone in stopped,
                **by_verdict,
            }
        )
    counts = {verdict.value: sum(v is verdict for v in verdicts.values()) for verdict in Verdict}
    return {"counts": counts, "zones": zones}
