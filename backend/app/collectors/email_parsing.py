"""Pure parsers for e-mail authentication records."""

from dataclasses import dataclass

LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
DMARC_POLICIES = frozenset({"none", "quarantine", "reject"})


@dataclass(frozen=True)
class SpfTerm:
    qualifier: str
    mechanism: str
    value: str | None


@dataclass(frozen=True)
class Spf:
    terms: tuple[SpfTerm, ...]
    redirect: str | None

    @property
    def all_qualifier(self) -> str | None:
        """'+all', '-all', '~all', '?all' or None when there is no `all` mechanism."""
        for term in self.terms:
            if term.mechanism == "all":
                return f"{term.qualifier}all"
        return None


def is_spf(record: str) -> bool:
    lowered = record.lower()
    return lowered == "v=spf1" or lowered.startswith("v=spf1 ")


def parse_spf(record: str) -> Spf:
    terms: list[SpfTerm] = []
    redirect: str | None = None
    for token in record.split()[1:]:
        lowered = token.lower()
        if lowered.startswith("redirect="):
            redirect = lowered.removeprefix("redirect=") or None
            continue
        qualifier = "+"
        if lowered[0] in "+-~?":
            qualifier, lowered = lowered[0], lowered[1:]
        name, separator, value = lowered.partition(":")
        if not separator:
            # "a/24" and "mx/24" carry a prefix length without a domain.
            name = name.split("/", 1)[0]
        if "=" in name:
            continue  # other modifiers, e.g. exp=
        terms.append(SpfTerm(qualifier, name, value or None))
    return Spf(tuple(terms), redirect)


def parse_tags(record: str) -> dict[str, str]:
    """`k=v; k2=v2` tag lists used by DMARC, DKIM, MTA-STS and TLS-RPT."""
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, separator, value = part.partition("=")
        if separator:
            tags.setdefault(key.strip().lower(), value.strip())
    return tags


def has_version(record: str, version: str) -> bool:
    first = record.split(";", 1)[0].replace(" ", "")
    return first.lower() == f"v={version}".lower()


def split_uris(value: str | None) -> list[str]:
    return [uri.strip() for uri in (value or "").split(",") if uri.strip()]
