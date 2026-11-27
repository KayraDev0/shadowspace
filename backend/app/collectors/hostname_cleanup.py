"""Cleans up the host names found in archived URLs.

Archives contain badly encoded links, so a "host name" may start with the leftover of an
encoded `//`, `\\`, `:` or `=`, e.g. `2ftestphp` for `testphp`.
"""

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

_DECODE_ROUNDS = 5
# Letters, digits and hyphens, not starting or ending with a hyphen.
_LDH_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# Any scheme followed by however many slashes decoding left behind.
_URL_START = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?/*", re.IGNORECASE)

# Longest first, so `25252fwww` is read as `www`.
_RESIDUE = ("25252f", "u002f", "252f", "253d", "2f", "5c", "3a", "3d", "25")
# Too common in real names (`3cx`) to mark a name on its own; only used to find duplicates.
_WEAK_RESIDUE = ("3",)
# A shorter remainder is not a plausible name: `2fa` is not a copy of `a`.
_MIN_REMAINDER = 2

ARCHIVE_SOURCE = "wayback"


def decode_repeatedly(text: str) -> str:
    """Percent-decode until nothing changes; links may be encoded several times over."""
    for _ in range(_DECODE_ROUNDS):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def url_hostname(url: str) -> str | None:
    """Host of an archived URL, decoded first."""
    decoded = decode_repeatedly(url).replace("\\", "/")
    try:
        host = urlsplit("//" + _URL_START.sub("", decoded, count=1)).hostname
    except ValueError:
        return None
    return host if host and "." in host else None


def is_ldh_name(name: str) -> bool:
    return all(_LDH_LABEL.match(label) for label in name.split("."))


@dataclass(frozen=True)
class ResidueReport:
    # Leftover name -> the name it is a copy of.
    removed: dict[str, str]
    # Look like leftovers, but there is no name they could be a copy of.
    suspicious: frozenset[str]


def find_residue(discovered: Mapping[str, Collection[str]]) -> ResidueReport:
    """Encoding leftovers among `discovered` (name -> sources).

    Only names that nothing but the archive reported are touched: any other source
    mentioning a name is evidence that it is real.
    """
    removed: dict[str, str] = {}
    suspicious: set[str] = set()
    for name, sources in discovered.items():
        if set(sources) != {ARCHIVE_SOURCE}:
            continue
        label, _, parent = name.partition(".")
        looks_like_residue = False
        for prefix in (*_RESIDUE, *_WEAK_RESIDUE):
            rest = label.removeprefix(prefix)
            if rest == label or len(rest) < _MIN_REMAINDER or rest.startswith("-"):
                continue
            if f"{rest}.{parent}" in discovered:
                removed[name] = f"{rest}.{parent}"
                break
            if prefix in _RESIDUE and rest[0].isalpha():
                looks_like_residue = True
        else:
            if looks_like_residue:
                suspicious.add(name)

    # `25252fwww` may point at `252fwww`, itself a copy: follow to the name that is kept.
    for name, original in removed.items():
        while original in removed:
            original = removed[original]
        removed[name] = original
    return ResidueReport(removed, frozenset(suspicious))
