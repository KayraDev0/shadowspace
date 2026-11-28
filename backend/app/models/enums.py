from enum import StrEnum


class InvestigationStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    # Stopped on request; what was collected until then is kept.
    STOPPED = "stopped"


class AssetType(StrEnum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CERT = "cert"
    MX = "mx"
    NS = "ns"
    ASN = "asn"
    TECHNOLOGY = "technology"
    TXT = "txt"


class RelationType(StrEnum):
    RESOLVES_TO = "resolves_to"
    HAS_SUBDOMAIN = "has_subdomain"
    MX_OF = "mx_of"
    NS_OF = "ns_of"
    TXT_OF = "txt_of"
    CNAME_TO = "cname_to"
    ISSUED_FOR = "issued_for"
    RUNS = "runs"
    ANNOUNCED_BY = "announced_by"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class VerificationMethod(StrEnum):
    DNS_TXT = "dns_txt"


class VerificationStatus(StrEnum):
    PENDING = "pending"
    VERIFIED = "verified"
    # The pending token or the verification ran out.
    EXPIRED = "expired"
    # Cancelled by the user, or the TXT record was gone when a Tier 2 scan re-checked it.
    REVOKED = "revoked"


class Tier2Outcome(StrEnum):
    # Created with the investigation; not yet run.
    PENDING = "pending"
    COMPLETED = "completed"
    STOPPED = "stopped"
    # The re-check at scan start failed: the scan ran with Tier 1 only.
    DENIED = "denied"
    FAILED = "failed"
