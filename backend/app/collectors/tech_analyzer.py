"""Names technologies from what `http_collector` already fetched and from the CPEs
InternetDB knows. No requests.

Runs as Tier 0, so the passive scope also enforces that it contacts nothing.
Fingerprints are data: `rules/tech/*.yaml`.
"""

import asyncio
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.analyzers.risk_engine import RULES_DIR
from app.collectors.base import (
    AssetIn,
    AssetRef,
    BaseCollector,
    CollectorResult,
    InvestigationContext,
)
from app.collectors.http_collector import HttpCollector, Observation, parse_cookie
from app.collectors.internetdb_collector import InternetDbCollector
from app.collectors.targets_collector import selected_hosts
from app.core.tiers import Tier
from app.models.enums import AssetType, RelationType

TECH_DIR = RULES_DIR / "tech"
CPE_FILE = RULES_DIR / "cpe" / "products.yaml"
# Vendor suffixes that say nothing in a name.
_VENDOR_SUFFIX = re.compile(r"_(project|software|inc|foundation|team)$")
# Values come from the target; long ones are not worth matching.
_MAX_VALUE = 500


def _check_pattern(pattern: str) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid pattern {pattern!r}: {exc}") from exc


class Fingerprint(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    category: str = Field(pattern=r"^[a-z_]+$")
    # Header name -> pattern; an empty pattern means the header only has to exist.
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: list[str] = Field(default_factory=list)
    generator: str | None = None
    scripts: list[str] = Field(default_factory=list)
    stylesheets: list[str] = Field(default_factory=list)
    # `vendor:product` of CPE names, to merge what InternetDB reports.
    cpe: list[str] = Field(default_factory=list)

    @field_validator("headers")
    @classmethod
    def _valid_header_patterns(cls, value: dict[str, str]) -> dict[str, str]:
        for pattern in value.values():
            _check_pattern(pattern)
        return {name.lower(): pattern for name, pattern in value.items()}

    @field_validator("cookies", "scripts", "stylesheets")
    @classmethod
    def _valid_patterns(cls, value: list[str]) -> list[str]:
        for pattern in value:
            _check_pattern(pattern)
        return value


@dataclass(frozen=True)
class Cpe:
    # a: application, o: operating system, h: hardware
    part: str
    vendor: str
    product: str
    version: str | None


def parse_cpe(text: str) -> Cpe | None:
    """`cpe:/a:vendor:product:version` and the 2.3 form `cpe:2.3:a:...`."""
    for prefix in ("cpe:2.3:", "cpe:/"):
        if text.startswith(prefix):
            fields = text.removeprefix(prefix).split(":")
            break
    else:
        return None
    if len(fields) < 3 or fields[0] not in {"a", "o", "h"} or not fields[2]:
        return None
    version = fields[3][:50] if len(fields) > 3 and fields[3] not in {"", "*", "-"} else None
    return Cpe(fields[0], fields[1][:100].lower(), fields[2][:100].lower(), version)


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    category: str | None = Field(default=None, pattern=r"^[a-z_]+$")


class CpeNames(BaseModel):
    model_config = ConfigDict(extra="forbid")

    products: dict[str, Product]
    words: dict[str, str]


@lru_cache
def cpe_data() -> CpeNames:
    return CpeNames.model_validate(yaml.safe_load(CPE_FILE.read_text(encoding="utf-8")))


def built_name(vendor: str, product: str) -> str:
    """`acme:odd_http_tool` -> `Acme Odd HTTP Tool`; the vendor is not said twice."""

    def words(text: str) -> list[str]:
        return [word for word in re.split(r"[_\s]+", text.replace("\\", "")) if word]

    owner = words(_VENDOR_SUFFIX.sub("", vendor))
    named = words(product)
    if named[: len(owner)] != owner and "".join(named) != "".join(owner):
        named = owner + named
    written = cpe_data().words
    return " ".join(written.get(word, word[:1].upper() + word[1:]) for word in named)


@lru_cache
def _cpe_names() -> dict[str, tuple[str, str]]:
    return {key: (f.name, f.category) for f in default_fingerprints() for key in f.cpe}


@dataclass(frozen=True)
class AddressDetection:
    """What InternetDB says runs on an address: not tied to any one host name."""

    name: str
    category: str
    version: str | None
    cpe: str


def detect_cpes(cpes: Iterable[str]) -> list[AddressDetection]:
    found: dict[str, AddressDetection] = {}
    for text in cpes:
        cpe = parse_cpe(text)
        # Hardware is not a technology the site is built with.
        if cpe is None or cpe.part == "h":
            continue
        key = f"{cpe.vendor}:{cpe.product}"
        default = "operating_system" if cpe.part == "o" else "other"
        if known := _cpe_names().get(key):
            name, category = known
        elif product := cpe_data().products.get(key):
            name, category = product.name, product.category or default
        else:
            name, category = built_name(cpe.vendor, cpe.product), default
        earlier = found.get(name)
        if earlier is None or (cpe.version and not earlier.version):
            found[name] = AddressDetection(name, category, cpe.version, text[:200])
    return [found[name] for name in sorted(found)]


@dataclass(frozen=True)
class Detection:
    name: str
    category: str
    version: str | None
    # Where it was seen, e.g. `header:server`.
    evidence: str


def load_fingerprints(directory: Path = TECH_DIR) -> tuple[Fingerprint, ...]:
    found: list[Fingerprint] = []
    for path in sorted(directory.glob("*.yaml")):
        entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        found.extend(Fingerprint.model_validate(entry) for entry in entries)
    names = [f.name for f in found]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise ValueError(f"duplicate fingerprints: {', '.join(duplicates)}")
    return tuple(found)


@lru_cache
def default_fingerprints() -> tuple[Fingerprint, ...]:
    return load_fingerprints()


def _candidates(
    fingerprint: Fingerprint, page: Observation, cookies: list[str]
) -> Iterator[tuple[str, str, str]]:
    """(pattern, value, evidence) for everything this fingerprint may match."""
    for header, pattern in fingerprint.headers.items():
        for value in page.headers.get_list(header):
            yield pattern, value, f"header:{header}"
    for pattern in fingerprint.cookies:
        for name in cookies:
            yield pattern, name, f"cookie:{name}"
    if fingerprint.generator:
        for value in page.signals.generators:
            yield fingerprint.generator, value, "meta:generator"
    for patterns, values, kind in (
        (fingerprint.scripts, page.signals.scripts, "script"),
        (fingerprint.stylesheets, page.signals.stylesheets, "stylesheet"),
    ):
        for pattern in patterns:
            for value in values:
                yield pattern, value, f"{kind}:{value.split('?')[0][:200]}"


def detect(page: Observation, fingerprints: Iterable[Fingerprint] | None = None) -> list[Detection]:
    cookies = [
        cookie["name"]
        for header in page.headers.get_list("set-cookie")
        if (cookie := parse_cookie(header))
    ]
    found = []
    for fingerprint in default_fingerprints() if fingerprints is None else fingerprints:
        best: Detection | None = None
        for pattern, value, evidence in _candidates(fingerprint, page, cookies):
            match = re.search(pattern, value[:_MAX_VALUE], re.IGNORECASE)
            if not match:
                continue
            version = match.groupdict().get("version")
            if best is None or version:
                best = Detection(fingerprint.name, fingerprint.category, version, evidence)
            if version:
                break
        if best:
            found.append(best)
    return found


def _by_host(observations: Iterable[Observation]) -> dict[str, dict[str, Detection]]:
    hosts: dict[str, dict[str, Detection]] = {}
    for page in observations:
        known = hosts.setdefault(page.host, {})
        for detection in detect(page):
            earlier = known.get(detection.name)
            if earlier is None or (detection.version and not earlier.version):
                known[detection.name] = detection
    return hosts


class TechAnalyzer(BaseCollector):
    name = "tech"
    namespace = "tech"
    category = "technology"
    tier = Tier.PASSIVE
    timeout_s = 60.0
    depends_on = ("targets",)
    # Either source is useful without the other.
    after = ("http", "internetdb")

    async def collect(self, ctx: InvestigationContext) -> CollectorResult:
        upstream = ctx.results.get(HttpCollector.name)
        observations = upstream.artifacts.get("observations", ()) if upstream else ()
        hosts = await asyncio.to_thread(_by_host, observations)
        passive = ctx.results.get(InternetDbCollector.name)
        addresses = [
            (record, detections)
            for record in (passive.raw.get("addresses", []) if passive else [])
            if record.get("found") and (detections := detect_cpes(record.get("cpes", [])))
        ]
        result = CollectorResult(raw=build_facts(hosts, addresses))
        _add_assets(ctx, result, hosts, addresses)
        await ctx.report({"found": len(result.raw["technologies"])}, 1.0)
        return result


AddressFindings = list[tuple[dict[str, Any], list[AddressDetection]]]


def build_facts(
    hosts: dict[str, dict[str, Detection]], addresses: AddressFindings
) -> dict[str, Any]:
    """`hosts` come from HTTP responses, `addresses` from InternetDB; kept apart."""
    technologies: dict[str, dict[str, Any]] = {}

    def entry(name: str, category: str) -> dict[str, Any]:
        return technologies.setdefault(
            name,
            {"name": name, "category": category, "sources": [], "hosts": [], "addresses": []},
        )

    for host, detections in sorted(hosts.items()):
        for name, detection in detections.items():
            entry(name, detection.category)["hosts"].append(
                {"host": host, "version": detection.version, "evidence": detection.evidence}
            )
    for record, found in addresses:
        for item in found:
            entry(item.name, item.category)["addresses"].append(
                {
                    "ip": record["ip"],
                    "version": item.version,
                    "cpe": item.cpe,
                    "hosts": record["hosts"],
                    "host_count": record["host_count"],
                }
            )
    for technology in technologies.values():
        technology["sources"] = [
            source
            for source, key in (("http", "hosts"), ("internetdb", "addresses"))
            if technology[key]
        ]
    ordered = sorted(technologies.values(), key=lambda t: (t["category"], t["name"]))
    examined = {*hosts, *(record["ip"] for record, _ in addresses)}
    return {"checked": len(examined) or None, "technologies": ordered}


def _technology(name: str, category: str) -> AssetIn:
    return AssetIn(type=AssetType.TECHNOLOGY, value=name, attributes={"category": category})


def _add_assets(
    ctx: InvestigationContext,
    result: CollectorResult,
    hosts: dict[str, dict[str, Detection]],
    addresses: AddressFindings,
) -> None:
    types = {host.name: host.asset_type for host in selected_hosts(ctx)}
    # Per selected host: what it showed itself, then what is known about its address.
    listed: dict[str, list[dict[str, Any]]] = {}
    for name, detections in sorted(hosts.items()):
        if name not in types:
            continue
        for _, d in sorted(detections.items()):
            listed.setdefault(name, []).append(
                {"name": d.name, "version": d.version, "category": d.category, "source": "http"}
            )
            ref = AssetRef(type=types[name], value=name)
            result.add_child(ref, _technology(d.name, d.category), RelationType.RUNS)
    for record, found in addresses:
        address = AssetRef(type=AssetType.IP, value=record["ip"])
        for item in found:
            result.add_child(address, _technology(item.name, item.category), RelationType.RUNS)
        for name in record["hosts"]:
            if name in types:
                listed.setdefault(name, []).extend(
                    {
                        "name": item.name,
                        "version": item.version,
                        "category": item.category,
                        "source": "internetdb",
                        "ip": record["ip"],
                    }
                    for item in found
                )
    for name, technologies in listed.items():
        attributes = {"technologies": technologies}
        result.assets.append(AssetIn(type=types[name], value=name, attributes=attributes))
