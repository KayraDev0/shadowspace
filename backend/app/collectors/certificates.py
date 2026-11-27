"""Reads certificates with `cryptography`. The certificates come from untrusted servers."""

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from app.collectors.trust import TrustStore

EXPIRING_WITHIN = timedelta(days=14)
MIN_RSA_BITS = 2048
WEAK_HASHES = frozenset({"md5", "sha1"})
_MAX_SANS = 200
_MAX_TEXT = 300
_UNREADABLE = (ValueError, TypeError, UnsupportedAlgorithm)


def _safe[T](read: Callable[[], T], default: T) -> T:
    try:
        return read()
    except _UNREADABLE:
        return default


def _name_attribute(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return str(values[0].value)[:_MAX_TEXT] if values else None


def _key_facts(certificate: x509.Certificate) -> tuple[str | None, int | None]:
    key = _safe(certificate.public_key, None)
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    return None, None


def _signature_hash(certificate: x509.Certificate) -> str | None:
    algorithm = _safe(lambda: certificate.signature_hash_algorithm, None)
    return None if algorithm is None else algorithm.name


def describe(certificate: x509.Certificate) -> dict[str, Any]:
    key_type, key_bits = _key_facts(certificate)
    subject = _safe(lambda: certificate.subject, x509.Name([]))
    issuer = _safe(lambda: certificate.issuer, x509.Name([]))
    return {
        "subject": subject.rfc4514_string()[:_MAX_TEXT],
        "subject_cn": _name_attribute(subject, NameOID.COMMON_NAME),
        "issuer": issuer.rfc4514_string()[:_MAX_TEXT],
        "issuer_cn": _name_attribute(issuer, NameOID.COMMON_NAME),
        "issuer_org": _name_attribute(issuer, NameOID.ORGANIZATION_NAME),
        "not_before": certificate.not_valid_before_utc.isoformat(),
        "not_after": certificate.not_valid_after_utc.isoformat(),
        "key_type": key_type,
        "key_bits": key_bits,
        "signature_hash": _signature_hash(certificate),
        "signature_algorithm": certificate.signature_algorithm_oid.dotted_string,
        "serial": format(certificate.serial_number, "x"),
        "sha256": certificate.fingerprint(hashes.SHA256()).hex(),
    }


def dns_names(certificate: x509.Certificate) -> list[str] | None:
    """The DNS names of the SAN extension; None when it cannot be read."""
    try:
        extension = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
    except x509.ExtensionNotFound:
        return []
    except (*_UNREADABLE, x509.DuplicateExtension):
        return None
    value = extension.value
    assert isinstance(value, x509.SubjectAlternativeName)
    return [name.lower().rstrip(".") for name in value.get_values_for_type(x509.DNSName)]


def name_matches(host: str, patterns: list[str]) -> bool:
    """Browser rules: SAN only, and `*` stands for exactly one whole leftmost label."""
    first, _, parent = host.lower().rstrip(".").partition(".")
    for pattern in patterns:
        if pattern == f"{first}.{parent}":
            return True
        if pattern.startswith("*.") and pattern[2:] == parent and "." in parent and first:
            return True
    return False


def _self_issued(certificate: x509.Certificate) -> bool:
    return bool(_safe(lambda: certificate.subject == certificate.issuer, False))


def is_self_signed(certificate: x509.Certificate) -> bool:
    if not _self_issued(certificate):
        return False
    try:
        certificate.verify_directly_issued_by(certificate)
    except InvalidSignature:
        return False
    except _UNREADABLE:
        # The signature cannot be checked; the matching names are the evidence left.
        return True
    return True


def analyse(
    host: str,
    chain: list[x509.Certificate],
    now: datetime,
    trust: TrustStore | None = None,
) -> dict[str, Any]:
    """`chain` is what the server sent, leaf first."""
    leaf = chain[0]
    sans = dns_names(leaf)
    # A root's own key and signature are trusted by configuration, not by its signature.
    judged = [leaf, *(c for c in chain[1:] if not _self_issued(c))]
    descriptions = [describe(c) for c in judged]
    weak_keys = [d for d in descriptions if d["key_type"] == "RSA" and d["key_bits"] < MIN_RSA_BITS]
    weak_signatures = [d for d in descriptions if d["signature_hash"] in WEAK_HASHES]
    remaining = leaf.not_valid_after_utc - now
    return {
        "certificate": {
            **describe(leaf),
            "sans": None if sans is None else sans[:_MAX_SANS],
            "san_count": None if sans is None else len(sans),
        },
        "chain": [describe(c) for c in chain[1:]],
        "days_left": remaining // timedelta(days=1),
        "expired": remaining < timedelta(0),
        "expiring": timedelta(0) <= remaining <= EXPIRING_WITHIN,
        "not_yet_valid": leaf.not_valid_before_utc > now,
        "self_signed": is_self_signed(leaf),
        # None: no trust store, or a signature on the way could not be checked.
        "trusted_chain": None if trust is None else trust.chains_to_root(chain),
        "hostname_match": None if sans is None else name_matches(host, sans),
        "weak_keys": [{"subject": d["subject"], "key_bits": d["key_bits"]} for d in weak_keys],
        "weak_signatures": [
            {"subject": d["subject"], "hash": d["signature_hash"]} for d in weak_signatures
        ],
    }
