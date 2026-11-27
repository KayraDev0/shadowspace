from enum import StrEnum


class InvestigationStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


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
