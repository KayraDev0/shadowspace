"""Tells noise apart from real names among unconfirmed archive-only names.

Web archives hold broken links, so many "host names" are other sites glued to the target,
cut-off words or typos. Only names that nothing but the archive reported *and* that have no
DNS record may be judged here; the caller makes that selection.
"""

from collections.abc import Collection
from dataclasses import dataclass
from enum import StrEnum

from app.core.validation import registrable_domain

# Endings that make an embedded name recognisably a domain. Newer TLDs such as `dev`,
# `app` or `cloud` are ordinary words in host names, so `api.dev` is not one.
_CLASSIC_TLDS = frozenset({"com", "net", "org", "info", "biz", "edu", "gov", "mil"})
# Country codes that are used as ordinary words too.
_WORDLIKE_COUNTRY_CODES = frozenset({"ai", "io"})
# Shortest reference label that a longer label may end with.
_MIN_ENDING = 4
# Shortest cut-off piece of a reference label.
_MIN_PIECE = 5
# Below this, two edits can turn one label into almost any other (`ww`, `b`, `p`).
_MIN_TYPO_LABEL = 5
_MAX_TYPO_DISTANCE = 2


class NoiseReason(StrEnum):
    # Discarded: not a name of this domain.
    EMBEDDED_DOMAIN = "embedded_domain"
    EMBEDDED_TARGET = "embedded_target"
    # Discarded when there is a name it is a copy of, otherwise only suspicious.
    ENCODING_LEFTOVER = "encoding_leftover"
    # Suspicious: listed, but probably not real.
    FRAGMENT = "fragment"
    TYPO = "typo"


@dataclass(frozen=True)
class Noise:
    reason: NoiseReason
    # The real name this one seems to be derived from, when there is one.
    related: str | None = None


def damerau_levenshtein(a: str, b: str) -> int:
    """Edit distance where swapping two neighbouring characters counts as one edit.

    This is the "optimal string alignment" variant: no substring is edited twice.
    """
    before: list[int] = []
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            cost = min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (char_a != char_b),
            )
            if i > 1 and j > 1 and char_a == b[j - 2] and a[i - 2] == char_b:
                cost = min(cost, before[j - 2] + 1)
            current.append(cost)
        before, previous = previous, current
    return previous[-1]


def _is_other_domain(name: str) -> bool:
    """A registrable domain (or below one) under a classic or country-code suffix."""
    if registrable_domain(name) is None:
        return False
    # The last label also covers second level suffixes such as `com.tr` or `co.uk`.
    tld = name.rpartition(".")[2]
    if len(tld) == 2:
        return tld not in _WORDLIKE_COUNTRY_CODES
    return tld in _CLASSIC_TLDS


def _by_first_label(names: Collection[str]) -> dict[str, str]:
    """First label -> the shortest (then alphabetically first) name that starts with it."""
    labels: dict[str, str] = {}
    for name in sorted(names, key=lambda n: (len(n), n)):
        labels.setdefault(name.partition(".")[0], name)
    return labels


class NoiseDetector:
    def __init__(self, domain: str, resolved: Collection[str], trusted: Collection[str]) -> None:
        """`resolved` names have addresses; `trusted` ones have high or medium confidence."""
        self._domain = domain
        self._known = frozenset((*resolved, *trusted))
        self._references = _by_first_label(self._known)
        self._resolved = _by_first_label(resolved)

    def embedded(self, name: str) -> Noise | None:
        """Another domain, or the target once more, inside the part below the target."""
        below = name.removesuffix(f".{self._domain}")
        position = below.find(self._domain)
        if position >= 0:
            # `a.example.comxyz.example.com` was most likely built from `a.example.com`.
            origin = f"{below[:position].rstrip('.')}.{self._domain}"
            return Noise(NoiseReason.EMBEDDED_TARGET, origin if origin in self._known else None)
        if _is_other_domain(below):
            return Noise(NoiseReason.EMBEDDED_DOMAIN)
        return None

    def suspicious(self, name: str) -> Noise | None:
        label = name.partition(".")[0]
        # A label some real name starts with is neither cut off nor misspelled, even if
        # it is close to another one (`testphp` and `testasp` are two edits apart).
        if label in self._references:
            return None
        return self._fragment(label) or self._typo(label)

    def _fragment(self, label: str) -> Noise | None:
        """`xxshop` (glued to the front) or `hopping` cut out of `shopping`."""
        endings = [
            known
            for known in self._references
            if len(known) >= _MIN_ENDING and label.endswith(known)
        ]
        if endings:
            return Noise(NoiseReason.FRAGMENT, self._references[max(sorted(endings), key=len)])
        if len(label) < _MIN_PIECE:
            return None
        wholes = [known for known in self._references if label in known]
        if wholes:
            whole = min(sorted(wholes), key=len)
            return Noise(NoiseReason.FRAGMENT, self._references[whole])
        return None

    def _typo(self, label: str) -> Noise | None:
        if len(label) < _MIN_TYPO_LABEL:
            return None
        close = [
            (distance, len(name), name)
            for known, name in self._resolved.items()
            if len(known) >= _MIN_TYPO_LABEL
            and abs(len(known) - len(label)) <= _MAX_TYPO_DISTANCE
            and (distance := damerau_levenshtein(label, known)) <= _MAX_TYPO_DISTANCE
        ]
        return Noise(NoiseReason.TYPO, min(close)[2]) if close else None
