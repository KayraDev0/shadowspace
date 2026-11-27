"""Parsers that turn RDAP JSON or WHOIS text into one common registration record."""

import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

REDACTED = "redacted"
_REDACTION_MARKERS = (
    "redacted",
    "privacy",
    "not disclosed",
    "withheld",
    "data protected",
    "gdpr",
    "hidden",
    "gizli",
)
_REGISTRANT_FIELDS = ("name", "organization", "email", "country")


@dataclass
class Registration:
    registrar: str | None = None
    registrar_iana_id: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    expires_at: datetime | None = None
    nameservers: list[str] = field(default_factory=list)
    statuses: list[str] = field(default_factory=list)
    registrant: dict[str, str | None] = field(
        default_factory=lambda: dict.fromkeys(_REGISTRANT_FIELDS)
    )
    redacted_fields: list[str] = field(default_factory=list)
    delegation_signed: bool | None = None

    def set_registrant(self, key: str, value: str | None) -> None:
        if not value or not value.strip():
            return
        value = value.strip()
        if is_redacted(value):
            value = REDACTED
            self.mark_redacted(f"registrant.{key}")
        self.registrant[key] = value

    def mark_redacted(self, name: str) -> None:
        if name not in self.redacted_fields:
            self.redacted_fields.append(name)

    def to_facts(self, now: datetime) -> dict[str, Any]:
        facts = asdict(self)
        for key in ("created_at", "updated_at", "expires_at"):
            value: datetime | None = getattr(self, key)
            facts[key] = value.isoformat() if value else None
        facts["age_days"] = (now - self.created_at).days if self.created_at else None
        facts["days_until_expiry"] = (self.expires_at - now).days if self.expires_at else None
        return facts


def is_redacted(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _REDACTION_MARKERS)


_DATE_FORMATS = ("%Y-%m-%d", "%Y-%b-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%d/%m/%Y")


def parse_date(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    text = value.strip().rstrip(".")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        head = text.split()[0].rstrip(".") if text else ""
        for fmt in _DATE_FORMATS:
            try:
                parsed = datetime.strptime(head, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# --- RDAP (RFC 9083) -------------------------------------------------------


def parse_rdap(data: dict[str, Any]) -> Registration:
    record = Registration()
    events = {
        "registration": "created_at",
        "expiration": "expires_at",
        "last changed": "updated_at",
    }
    for event in _dicts(data.get("events")):
        attr = events.get(str(event.get("eventAction")))
        if attr:
            setattr(record, attr, parse_date(event.get("eventDate")))

    record.statuses = [str(s) for s in data.get("status") or []]
    record.nameservers = sorted(
        {
            str(ns["ldhName"]).lower().rstrip(".")
            for ns in _dicts(data.get("nameservers"))
            if ns.get("ldhName")
        }
    )
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict) and "delegationSigned" in secure_dns:
        record.delegation_signed = bool(secure_dns["delegationSigned"])

    for entity in _walk_entities(data.get("entities")):
        roles = entity.get("roles") or []
        card = _vcard(entity)
        if "registrar" in roles and record.registrar is None:
            record.registrar = card.get("fn") or card.get("org") or entity.get("handle")
            for public_id in _dicts(entity.get("publicIds")):
                if "iana" in str(public_id.get("type", "")).lower():
                    record.registrar_iana_id = str(public_id.get("identifier"))
        if "registrant" in roles:
            record.set_registrant("name", card.get("fn"))
            record.set_registrant("organization", card.get("org"))
            record.set_registrant("email", card.get("email"))
            record.set_registrant("country", card.get("country"))

    # RFC 9537 explicit redaction list.
    for item in _dicts(data.get("redacted")):
        name = item.get("name")
        label = (name.get("type") or name.get("description")) if isinstance(name, dict) else name
        if not label:
            continue
        record.mark_redacted(str(label))
        lowered = str(label).lower()
        if lowered.startswith("registrant"):
            for key in _REGISTRANT_FIELDS:
                if key in lowered:
                    record.registrant[key] = REDACTED
    return record


def _dicts(value: object) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _walk_entities(value: object, depth: int = 0) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for entity in _dicts(value):
        found.append(entity)
        if depth < 3:
            found.extend(_walk_entities(entity.get("entities"), depth + 1))
    return found


def _vcard(entity: dict[str, Any]) -> dict[str, str]:
    """Extract the few jCard (RFC 7095) properties we use."""
    card: dict[str, str] = {}
    array = entity.get("vcardArray")
    if not (isinstance(array, list) and len(array) > 1 and isinstance(array[1], list)):
        return card
    for prop in array[1]:
        if not (isinstance(prop, list) and len(prop) >= 4):
            continue
        name, params, value = prop[0], prop[1], prop[3]
        if name in ("fn", "org", "email") and isinstance(value, str) and value:
            card[name] = value
        elif name == "adr":
            country = params.get("cc") if isinstance(params, dict) else None
            if not country and isinstance(value, list) and value and isinstance(value[-1], str):
                country = value[-1]
            if country:
                card["country"] = str(country)
    return card


# --- WHOIS -----------------------------------------------------------------

_NOT_FOUND = re.compile(
    r"^\W*(no match|not found|no data found|no entries found|domain not found|"
    r"the queried object does not exist|status:\s*(free|available))",
    re.IGNORECASE | re.MULTILINE,
)

_WHOIS_KEYS: dict[str, str] = {
    "registrar": "registrar",
    "registrar name": "registrar",
    "sponsoring registrar": "registrar",
    "registrar iana id": "registrar_iana_id",
    "creation date": "created_at",
    "created": "created_at",
    "created on": "created_at",
    "registered on": "created_at",
    "registration time": "created_at",
    "updated date": "updated_at",
    "last updated": "updated_at",
    "last-update": "updated_at",
    "changed": "updated_at",
    "registry expiry date": "expires_at",
    "registrar registration expiration date": "expires_at",
    "expiry date": "expires_at",
    "expiration date": "expires_at",
    "expiration time": "expires_at",
    "expires": "expires_at",
    "expires on": "expires_at",
    "paid-till": "expires_at",
    "name server": "nameserver",
    "nameserver": "nameserver",
    "nserver": "nameserver",
    "domain status": "status",
    "status": "status",
    "registrant name": "registrant.name",
    "registrant organization": "registrant.organization",
    "registrant email": "registrant.email",
    "registrant country": "registrant.country",
}


def is_whois_not_found(text: str) -> bool:
    return _NOT_FOUND.search(text) is not None


def parse_whois(text: str) -> Registration:
    """Handles the common `Key: value` layout and the sectioned TRABİS (.tr) layout."""
    record = Registration()
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("%", "#", ">>>")):
            continue
        if line.startswith("**"):
            title, _, value = line.lstrip("* ").partition(":")
            section = title.strip().lower()
            if section == "registrant" and value.strip():
                record.set_registrant("name", value)
            continue

        # TRABİS pads keys with dots: "Created on..............: 2001-Aug-23."
        key, separator, value = line.partition(":")
        key = key.strip().rstrip(". ").lower()
        value = value.strip()

        if section == "domain servers" and not separator:
            _add_nameserver(record, line)
        elif section == "registrant" and not separator:
            if record.registrant["name"] is None:
                record.set_registrant("name", line)
        elif section == "registrar" and key == "organization name" and value:
            record.registrar = value
        elif separator and value:
            _apply_whois_field(record, _WHOIS_KEYS.get(key), value)
    return record


def _apply_whois_field(record: Registration, target: str | None, value: str) -> None:
    if target is None:
        return
    if target == "nameserver":
        _add_nameserver(record, value)
    elif target == "status":
        # ICANN lines are "<status> <url>".
        status = value.split(" http")[0].strip()
        if status not in record.statuses:
            record.statuses.append(status)
    elif target.startswith("registrant."):
        record.set_registrant(target.removeprefix("registrant."), value)
    elif target.endswith("_at"):
        if getattr(record, target) is None:
            setattr(record, target, parse_date(value))
    elif getattr(record, target) is None:
        setattr(record, target, value)


def _add_nameserver(record: Registration, value: str) -> None:
    host = value.split()[0].lower().rstrip(".")
    if "." in host and host not in record.nameservers:
        record.nameservers.append(host)
