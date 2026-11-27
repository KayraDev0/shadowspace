"""Which names to keep when there are more than a limit allows.

Used for both limits: the names that are verified (`SUBDOMAIN_MAX`) and the hosts that
are contacted (`HTTP_HOST_LIMIT`). Nothing is ever cut alphabetically: names are ranked,
and numbered families such as `node-1` … `node-9000` are kept from filling a limit.
"""

import re
from collections import Counter
from collections.abc import Collection, Iterable, Mapping
from enum import IntEnum

from app.collectors.subdomain_facts import CERT_SOURCES

# A source other than the web archive that names a host: it is likely in real use.
INDEPENDENT_SOURCES = CERT_SOURCES | {"hackertarget", "otx", "subfinder"}
# Most names of one pattern taken before every other name had its chance.
PER_PATTERN = 3
_DIGITS = re.compile(r"\d+")


class Rank(IntEnum):
    # The investigated name, its apex and their `www`.
    ESSENTIAL = 0
    MULTI_SOURCE = 1
    OWN_RECORD = 2
    SINGLE_SOURCE = 3
    # Only the web archive, or nothing, vouches for the name.
    WEAK = 4


def source_families(sources: Iterable[str]) -> frozenset[str]:
    """Independent witnesses. Both certificate sources read the same transparency logs,
    so together they are one."""
    return frozenset(
        "certificate" if source in CERT_SOURCES else source
        for source in sources
        if source in INDEPENDENT_SOURCES
    )


def essential_names(fqdn: str, apex: str) -> tuple[str, ...]:
    """In order of importance."""
    return tuple(dict.fromkeys((fqdn, f"www.{fqdn}", apex, f"www.{apex}")))


def pattern_of(name: str) -> str:
    """`wowmoarhost12.example.com` -> `wowmoarhost#.example.com`."""
    first, dot, rest = name.partition(".")
    return f"{_DIGITS.sub('#', first)}{dot}{rest}"


def rank(name: str, sources: Collection[str], essential: Collection[str], own_record: bool) -> Rank:
    if name in essential:
        return Rank.ESSENTIAL
    families = source_families(sources)
    if len(families) >= 2:
        return Rank.MULTI_SOURCE
    if own_record:
        return Rank.OWN_RECORD
    return Rank.SINGLE_SOURCE if families else Rank.WEAK


def sort_key(
    name: str, sources: Collection[str], essential: tuple[str, ...], own_record: bool
) -> tuple[int, int, int, str]:
    level = rank(name, sources, essential, own_record)
    position = essential.index(name) if level is Rank.ESSENTIAL else 0
    # Within a rank, a name more sources mention comes first.
    return (level, position, -len(set(sources)), name)


def cut_names(
    sources: Mapping[str, Collection[str]], fqdn: str, apex: str, limit: int
) -> list[str]:
    """The names to keep, best first.

    Essential and multi-source names are never dropped, even beyond the limit. Whether a
    name has its own DNS record is not known yet at this point.
    """
    essential = essential_names(fqdn, apex)
    ordered = sorted(sources, key=lambda n: sort_key(n, sources[n], essential, False))
    if len(ordered) <= limit:
        return ordered
    kept = {n for n in ordered if rank(n, sources[n], essential, False) <= Rank.MULTI_SOURCE}
    patterns = Counter(pattern_of(name) for name in kept)
    # First at most PER_PATTERN of each pattern, then whatever still fits.
    for per_pattern in (PER_PATTERN, None):
        for name in ordered:
            if len(kept) >= limit:
                break
            pattern = pattern_of(name)
            if name in kept or (per_pattern is not None and patterns[pattern] >= per_pattern):
                continue
            kept.add(name)
            patterns[pattern] += 1
    return [name for name in ordered if name in kept]
