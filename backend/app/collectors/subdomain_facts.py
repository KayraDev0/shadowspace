"""Facts about verified subdomains, as input for the `subdomain` risk rules."""

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Set
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.collectors.hostname_cleanup import ARCHIVE_SOURCE
from app.collectors.name_noise import Noise, NoiseDetector, NoiseReason
from app.core.validation import registrable_domain

# Name parts, e.g. `dev` also matches `dev2.example.com` and `api-dev.example.com`.
DEV_WORDS = frozenset(
    {
        "alpha",
        "beta",
        "demo",
        "dev",
        "devel",
        "develop",
        "development",
        "int",
        "integration",
        "nonprod",
        "preprod",
        "qa",
        "sandbox",
        "stage",
        "staging",
        "test",
        "testing",
        "uat",
    }
)
SENSITIVE_WORDS = frozenset(
    {
        "admin",
        "administrator",
        "citrix",
        "confluence",
        "cpanel",
        "git",
        "gitlab",
        "grafana",
        "jenkins",
        "jira",
        "kibana",
        "owa",
        "phpmyadmin",
        "portainer",
        "rancher",
        "rdp",
        "remote",
        "sonarqube",
        "vpn",
        "webmin",
    }
)
CERT_SOURCES = frozenset({"crtsh", "certspotter"})

# Deliberately narrower than "not public": documentation or reserved ranges leak nothing.
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
_SEPARATORS = re.compile(r"[._-]+")


class SubdomainStatus(StrEnum):
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    WILDCARD = "wildcard"


class NameConfidence(StrEnum):
    """How sure we are that a name really is, or was, part of the domain."""

    HIGH = "high"
    MEDIUM = "medium"
    # Only the web archive mentions it and nothing confirms it.
    LOW = "low"


@dataclass(frozen=True)
class Verified:
    name: str
    status: SubdomainStatus
    sources: tuple[str, ...]
    a: tuple[str, ...] = ()
    aaaa: tuple[str, ...] = ()
    cname_chain: tuple[str, ...] = ()
    # A lookup failed, so "unresolved" is not a fact.
    dns_error: bool = False
    # The zone whose wildcard record answers this name.
    wildcard_zone: str | None = None

    @property
    def has_dns_record(self) -> bool:
        return bool(self.a or self.aaaa or self.cname_chain)

    @property
    def confidence(self) -> NameConfidence:
        # A live record (wildcard answers and dangling CNAMEs included) beats any source.
        if (
            self.status is SubdomainStatus.RESOLVED
            or self.has_dns_record
            or CERT_SOURCES.intersection(self.sources)
        ):
            return NameConfidence.HIGH
        # A failed lookup does not confirm an archived name either.
        if set(self.sources) == {ARCHIVE_SOURCE}:
            return NameConfidence.LOW
        return NameConfidence.MEDIUM


def is_internal_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip in network for network in _INTERNAL_NETWORKS)


def matches_words(name: str, domain: str, words: frozenset[str]) -> bool:
    labels = name.removesuffix(f".{domain}")
    return any(part.rstrip("0123456789") in words for part in _SEPARATORS.split(labels))


def is_third_party(target: str, domain: str) -> bool:
    owner = registrable_domain(target)
    return owner is not None and owner != domain


def is_noise_candidate(item: Verified) -> bool:
    """Archive-only and definitely without a DNS record.

    A failed lookup or any record, wildcard answers included, leaves room for the name
    being real.
    """
    return (
        set(item.sources) == {ARCHIVE_SOURCE}
        and item.status is SubdomainStatus.UNRESOLVED
        and not item.dns_error
        and not item.has_dns_record
    )


@dataclass(frozen=True)
class NoiseReport:
    discarded: dict[str, Noise]
    suspicious: dict[str, Noise]


def find_noise(items: list[Verified], domain: str, encoding_suspects: Set[str]) -> NoiseReport:
    detector = NoiseDetector(
        domain,
        resolved=[i.name for i in items if i.status is SubdomainStatus.RESOLVED],
        trusted=[i.name for i in items if i.confidence is not NameConfidence.LOW],
    )
    # A name another record points at is in use, however odd it looks.
    targets = {target for item in items for target in item.cname_chain}
    discarded: dict[str, Noise] = {}
    suspicious: dict[str, Noise] = {}
    for item in items:
        if item.name in targets or not is_noise_candidate(item):
            continue
        if noise := detector.embedded(item.name):
            discarded[item.name] = noise
        elif item.name in encoding_suspects:
            suspicious[item.name] = Noise(NoiseReason.ENCODING_LEFTOVER)
        elif noise := detector.suspicious(item.name):
            suspicious[item.name] = noise
    return NoiseReport(discarded, suspicious)


def is_junk_wildcard(item: Verified, detector: NoiseDetector, suspects: Set[str]) -> bool:
    """Archive junk that only a wildcard record makes resolve.

    It keeps its confidence and is not marked, but is never contacted. Only the clear cases:
    the typo and fragment heuristics would also hit real sibling names.
    """
    return (
        item.status is SubdomainStatus.WILDCARD
        and set(item.sources) == {ARCHIVE_SOURCE}
        and (item.name in suspects or detector.embedded(item.name) is not None)
    )


def build_facts(
    items: list[Verified],
    domain: str,
    wildcard: dict[str, Any],
    discarded: Mapping[str, Noise],
    suspicious: int,
) -> dict[str, Any]:
    by_status = Counter(item.status for item in items if not item.dns_error)
    # Rules only ever see names we have some reason to believe in.
    trusted = [i for i in items if i.confidence is not NameConfidence.LOW]
    resolved = [i for i in trusted if i.status is SubdomainStatus.RESOLVED]
    private = [
        {"name": i.name, "ips": ips}
        for i in resolved
        if (ips := [ip for ip in (*i.a, *i.aaaa) if is_internal_ip(ip)])
    ]
    # Certificate sources only: names known just from the archive are mostly junk.
    stale = [
        i
        for i in trusted
        if i.status is SubdomainStatus.UNRESOLVED
        and not i.dns_error
        and CERT_SOURCES.intersection(i.sources)
    ]
    third_party = [
        {"name": i.name, "target": external[-1]}
        for i in trusted
        if i.status is not SubdomainStatus.WILDCARD
        and (external := [t for t in i.cname_chain if is_third_party(t, domain)])
    ]
    return {
        "counts": {
            "total": len(items),
            "resolved": by_status[SubdomainStatus.RESOLVED],
            "unresolved": by_status[SubdomainStatus.UNRESOLVED],
            "wildcard": by_status[SubdomainStatus.WILDCARD],
            "unknown": sum(item.dns_error for item in items),
            # Overlaps the statuses above: only the archive mentions these, unconfirmed.
            "archive_only": len(items) - len(trusted),
            # Part of `archive_only`.
            "suspicious": suspicious,
        },
        "sources": dict(sorted(Counter(s for item in items for s in item.sources).items())),
        "wildcard": wildcard,
        # Not part of any other number: these were dropped as noise.
        "discarded": _listed(
            {"name": name, "reason": noise.reason.value, "related": noise.related}
            for name, noise in sorted(discarded.items())
        ),
        "private_ip": _listed(private),
        "dev": _listed(i.name for i in resolved if matches_words(i.name, domain, DEV_WORDS)),
        "sensitive": _listed(
            i.name for i in resolved if matches_words(i.name, domain, SENSITIVE_WORDS)
        ),
        "stale_certificates": {
            **_listed({"name": i.name, "sources": list(i.sources)} for i in stale),
            # How many of the counted names each certificate source reported.
            "by_source": dict(
                sorted(Counter(s for i in stale for s in i.sources if s in CERT_SOURCES).items())
            ),
        },
        "third_party_cname": _listed(third_party),
    }


def _listed(entries: Iterable[Any]) -> dict[str, Any]:
    values = list(entries)
    # Complete (bounded by SUBDOMAIN_MAX), so findings can be matched to subdomains.
    return {"count": len(values), "names": values}
