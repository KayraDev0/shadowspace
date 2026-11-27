"""Shared async DNS client with explicit "not found" vs "unknown" outcomes."""

import asyncio
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.core.config import Settings
from app.core.tiers import ensure_dns_allowed


class DnsStatus(StrEnum):
    OK = "ok"
    NO_ANSWER = "no_answer"
    NXDOMAIN = "nxdomain"
    ERROR = "error"


@dataclass(frozen=True)
class DnsAnswer:
    name: str
    rdtype: str
    status: DnsStatus
    records: tuple[str, ...] = ()
    ttl: int | None = None
    error: str | None = None

    @property
    def conclusive(self) -> bool:
        """False when we could not find out whether the record exists."""
        return self.status is not DnsStatus.ERROR


class Resolver(Protocol):
    async def resolve(self, qname: str, rdtype: str) -> Any: ...


def build_resolver(settings: Settings) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = settings.dns_timeout_s
    resolver.lifetime = settings.dns_timeout_s
    return resolver


class DnsClient:
    def __init__(self, resolver: Resolver, *, retries: int = 1, concurrency: int = 20) -> None:
        self._resolver = resolver
        self._retries = retries
        self._semaphore = asyncio.Semaphore(concurrency)
        self.concurrency = concurrency

    async def query(self, name: str, rdtype: str) -> DnsAnswer:
        ensure_dns_allowed(name, rdtype)
        error = "unknown error"
        for _ in range(self._retries + 1):
            try:
                async with self._semaphore:
                    answer = await self._resolver.resolve(name, rdtype)
            except dns.resolver.NXDOMAIN:
                return DnsAnswer(name, rdtype, DnsStatus.NXDOMAIN)
            except dns.resolver.NoAnswer:
                return DnsAnswer(name, rdtype, DnsStatus.NO_ANSWER)
            except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
                error = type(exc).__name__
                continue
            except dns.exception.DNSException as exc:
                error = type(exc).__name__
                break
            ttl = answer.rrset.ttl if answer.rrset is not None else None
            records = tuple(_record_text(rdtype, rdata) for rdata in answer)
            return DnsAnswer(name, rdtype, DnsStatus.OK, records, ttl)
        return DnsAnswer(name, rdtype, DnsStatus.ERROR, error=error)


def _record_text(rdtype: str, rdata: Any) -> str:
    if rdtype == "TXT":
        # A TXT record may be split into several strings that must be concatenated.
        return b"".join(rdata.strings).decode("utf-8", errors="replace")
    return str(rdata.to_text())
