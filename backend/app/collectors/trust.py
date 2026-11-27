"""Does the chain a server sent lead to a root of Mozilla's list?

The list comes from the `certifi` package, not from the machine, so the same chain gets
the same answer everywhere; its version is recorded with the evidence.

Only the signatures along the path are checked. Dates, host names and key strength are
deliberately ignored: each has its own finding, and an expired certificate must not
also be reported as untrusted. This is not a browser's full validation, and no missing
intermediate is fetched.
"""

import re
import warnings
from collections.abc import Iterable, Sequence
from functools import lru_cache
from pathlib import Path

import certifi
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning

_UNREADABLE = (ValueError, TypeError, UnsupportedAlgorithm)
# Servers choose what they send; both limits keep the path search small.
_MAX_SENT = 20
_MAX_DEPTH = 10
STORE_NAME = "certifi (Mozilla root list)"


def _signed_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool | None:
    try:
        try:
            certificate.verify_directly_issued_by(issuer)
        except (ValueError, UnsupportedAlgorithm):
            # It refuses SHA-1 ("unsupported signature algorithm"), which old chains still
            # use and which has its own finding. Callers only pass matching names.
            _verify_with_key(certificate, issuer)
    except InvalidSignature:
        return False
    except _UNREADABLE:
        return None
    return True


def _verify_with_key(certificate: x509.Certificate, issuer: x509.Certificate) -> None:
    algorithm = certificate.signature_hash_algorithm
    key = issuer.public_key()
    signature, signed = certificate.signature, certificate.tbs_certificate_bytes
    if isinstance(key, rsa.RSAPublicKey) and algorithm is not None:
        key.verify(signature, signed, padding.PKCS1v15(), algorithm)
    elif isinstance(key, ec.EllipticCurvePublicKey) and algorithm is not None:
        key.verify(signature, signed, ec.ECDSA(algorithm))
    else:
        raise UnsupportedAlgorithm("this signature cannot be checked")


def _is_ca(certificate: x509.Certificate) -> bool:
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        return False
    except (*_UNREADABLE, x509.DuplicateExtension):
        return False
    return bool(constraints.value.ca)


class TrustStore:
    def __init__(
        self, roots: Iterable[x509.Certificate], *, name: str = STORE_NAME, version: str = ""
    ) -> None:
        self.name, self.version = name, version
        self._by_subject: dict[x509.Name, list[x509.Certificate]] = {}
        self._fingerprints: set[bytes] = set()
        for root in roots:
            try:
                self._by_subject.setdefault(root.subject, []).append(root)
                self._fingerprints.add(root.fingerprint(hashes.SHA256()))
            except _UNREADABLE:
                continue

    def __len__(self) -> int:
        return len(self._fingerprints)

    def describe(self) -> dict[str, object]:
        return {"name": self.name, "version": self.version, "roots": len(self)}

    def chains_to_root(self, chain: Sequence[x509.Certificate]) -> bool | None:
        """`chain` is leaf first. None when a signature or name could not be checked."""
        sent = list(chain[:_MAX_SENT])
        unchecked = False
        seen: set[int] = set()

        def search(current: x509.Certificate, depth: int) -> bool:
            nonlocal unchecked
            for root in self._by_subject.get(current.issuer, ()):
                signed = _signed_by(current, root)
                if signed:
                    return True
                unchecked = unchecked or signed is None
            if depth >= _MAX_DEPTH:
                return False
            for index, candidate in enumerate(sent):
                if index == 0 or index in seen or candidate.subject != current.issuer:
                    continue
                if not _is_ca(candidate):
                    continue
                signed = _signed_by(current, candidate)
                unchecked = unchecked or signed is None
                if signed:
                    seen.add(index)
                    if search(candidate, depth + 1):
                        return True
            return False

        try:
            leaf = sent[0]
            if leaf.fingerprint(hashes.SHA256()) in self._fingerprints or search(leaf, 0):
                return True
        except _UNREADABLE:
            return None
        return None if unchecked else False


_PEM_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


def load_bundle(pem: bytes, version: str = "") -> TrustStore:
    """One at a time, so a root the library rejects does not take the others with it."""
    roots = []
    with warnings.catch_warnings():
        # Some long-standing roots break newer rules; they are still trusted roots.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        for block in _PEM_BLOCK.findall(pem):
            try:
                roots.append(x509.load_pem_x509_certificate(block))
            except ValueError:
                continue
        return TrustStore(roots, version=version)


@lru_cache
def default_trust_store() -> TrustStore | None:
    try:
        pem = Path(certifi.where()).read_bytes()
    except OSError:
        return None
    store = load_bundle(pem, certifi.__version__)
    return store if len(store) else None
