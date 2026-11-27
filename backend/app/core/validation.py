"""Input validation for investigation targets.

Only the shape of the input is checked here. Protection against requests to private
addresses lives in `core/netguard.py` and is applied at connection time.
"""

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum

import idna
import tldextract

# Bundled Public Suffix List snapshot only: no network fetch, no disk cache.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")
_RESERVED_SUFFIXES = ("localhost", "local", "internal", "home.arpa")
_MAX_INPUT = 1000
_MAX_NAME = 253


class DomainError(StrEnum):
    EMPTY = "empty"
    TOO_LONG = "too_long"
    NOT_A_DOMAIN = "not_a_domain"
    IP_ADDRESS = "ip_address"
    RESERVED_NAME = "reserved_name"
    SINGLE_LABEL = "single_label"
    INVALID_LABEL = "invalid_label"
    UNKNOWN_SUFFIX = "unknown_suffix"
    PUBLIC_SUFFIX = "public_suffix"


class DomainValidationError(ValueError):
    def __init__(self, code: DomainError) -> None:
        super().__init__(code.value)
        self.code = code


@dataclass(frozen=True)
class DomainTarget:
    fqdn: str
    registrable_domain: str
    suffix: str


def registrable_domain(fqdn: str) -> str | None:
    """Organizational domain according to the Public Suffix List."""
    return _extract(fqdn).top_domain_under_public_suffix or None


def validate_domain(raw: str) -> DomainTarget:
    value = raw.strip()
    if not value:
        raise DomainValidationError(DomainError.EMPTY)
    if len(value) > _MAX_INPUT:
        raise DomainValidationError(DomainError.TOO_LONG)
    if _is_ip(value):
        raise DomainValidationError(DomainError.IP_ADDRESS)
    if any(char in value for char in "/\\:@?#*% \t\r\n"):
        raise DomainValidationError(DomainError.NOT_A_DOMAIN)

    value = value.removesuffix(".").lower()
    if len(value) > _MAX_NAME:
        raise DomainValidationError(DomainError.TOO_LONG)
    try:
        ascii_name = idna.encode(value, uts46=True).decode("ascii").lower().removesuffix(".")
    except (idna.IDNAError, UnicodeError) as exc:
        raise DomainValidationError(DomainError.INVALID_LABEL) from exc

    # Checked after IDNA mapping so full-width digits and dots cannot slip through.
    labels = ascii_name.split(".")
    if _is_ip(ascii_name) or _NUMERIC_LABEL.match(labels[-1]):
        raise DomainValidationError(DomainError.IP_ADDRESS)
    if any(ascii_name == s or ascii_name.endswith(f".{s}") for s in _RESERVED_SUFFIXES):
        raise DomainValidationError(DomainError.RESERVED_NAME)
    if len(ascii_name) > _MAX_NAME:
        raise DomainValidationError(DomainError.TOO_LONG)
    if len(labels) < 2:
        raise DomainValidationError(DomainError.SINGLE_LABEL)
    if not all(_LABEL.match(label) for label in labels):
        raise DomainValidationError(DomainError.INVALID_LABEL)

    parts = _extract(ascii_name)
    if not parts.suffix:
        raise DomainValidationError(DomainError.UNKNOWN_SUFFIX)
    if not parts.domain:
        raise DomainValidationError(DomainError.PUBLIC_SUFFIX)
    return DomainTarget(ascii_name, parts.top_domain_under_public_suffix, parts.suffix)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    return True
