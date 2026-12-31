# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""X.509 strength checks shared by findings and certificate scoring."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography.x509.oid import PublicKeyAlgorithmOID

from .algorithm_profile import classify_signature_algorithm
from .certificate_usage import ML_KEM_LEVELS
from .signatures import classify_pqc_signature

if TYPE_CHECKING:
    from .certificate import CertificateDetails

# BreachSAFE certificate-v2 policy. The two columns describe different roles.
_SUBJECT_POINTS = {1: 140, 2: 155, 3: 175, 5: 200}
_ISSUER_POINTS = {1: 100, 2: 110, 3: 125, 5: 150}
_FIXED_KEYS = {
    PublicKeyAlgorithmOID.ED25519.dotted_string: "Ed25519",
    PublicKeyAlgorithmOID.ED448.dotted_string: "Ed448",
    PublicKeyAlgorithmOID.X25519.dotted_string: "X25519",
    PublicKeyAlgorithmOID.X448.dotted_string: "X448",
}
_MIN_RSA_BITS = 2048
_MIN_EC_BITS = 224
_FULL_RSA_BITS = 3072
_FULL_EC_BITS = 256
_RSA_KEYS = {
    PublicKeyAlgorithmOID.RSAES_PKCS1_v1_5.dotted_string,
    PublicKeyAlgorithmOID.RSASSA_PSS.dotted_string,
    "1.2.840.113549.1.1.7",
}


_SUBJECT_FULL_BITS = {
    **dict.fromkeys(_RSA_KEYS, _FULL_RSA_BITS),
    PublicKeyAlgorithmOID.EC_PUBLIC_KEY.dotted_string: _FULL_EC_BITS,
}


def weak_certificate_key(algorithm: str, bits: int | None) -> bool:
    """Use the same classical floors for TLS and offline certificates."""
    if bits is None or classify_pqc_signature(algorithm):
        return False
    minimum = _key_floor(algorithm.casefold())
    return minimum is not None and bits < minimum


def _key_floor(name: str) -> int | None:
    """ECDSA shares the EC minimum despite the DSA suffix."""
    if "ec" in name:
        return _MIN_EC_BITS
    if any(token in name for token in ("rsa", "dsa", "dh")):
        return _MIN_RSA_BITS
    return None


def weak_signature_digest(algorithm: str, digest: str | None = None) -> bool:
    """A parameterized signature such as RSA-PSS can carry a separate hash."""
    name = (digest or algorithm).casefold().replace("-", "")
    return "md5" in name or "sha1" in name


def subject_credit(cert: CertificateDetails) -> tuple[str, int | None]:
    """Use the actual SubjectPublicKeyInfo identifier, never the issuer algorithm."""
    oid = cert.public_key_oid or ""
    if pq := classify_pqc_signature(oid):
        return pq[0], _SUBJECT_POINTS[pq[1]]
    if level := ML_KEM_LEVELS.get(oid):
        return cert.public_key_algorithm or oid, _SUBJECT_POINTS[level]
    if oid in _FIXED_KEYS:
        return _FIXED_KEYS[oid], 110
    return _sized_subject(cert, oid)


def _sized_subject(cert: CertificateDetails, oid: str) -> tuple[str, int | None]:
    """Require a measured bit count for variable-size public keys."""
    name = cert.public_key_algorithm or oid
    bits = cert.public_key_bits
    if not bits or not oid:
        return name, None
    label = f"{name} · {bits} bits"
    if weak_certificate_key(name, bits):
        return label, 0
    threshold = _SUBJECT_FULL_BITS.get(oid)
    if threshold is None:
        return label, None
    return label, 110 if bits >= threshold else 85


_ISSUER_HASHES = {
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3-256",
    "sha3-384",
    "sha3-512",
}


def issuer_credit(cert: CertificateDetails) -> tuple[str, int | None, bool]:
    """Allow family-only credit when the issuer's public key was not observed."""
    name = cert.signature_algorithm
    if pq := classify_pqc_signature(name):
        return pq[0], _ISSUER_POINTS[pq[1]], False
    if weak_signature_digest(name, cert.signature_hash):
        return f"{name} · obsolete digest", 0, False
    return _classical_issuer(cert)


def _classical_issuer(cert: CertificateDetails) -> tuple[str, int | None, bool]:
    """EdDSA carries the digest choice in its signature method."""
    name = cert.signature_algorithm
    profile = classify_signature_algorithm(name)
    if profile is None:
        return name, None, False
    if profile.family == "EdDSA":
        return name, 80, False
    if profile.family not in {"RSA", "ECDSA"}:
        return name, None, False
    if cert.signature_hash not in _ISSUER_HASHES:
        return name, None, False
    return _sized_issuer(name, profile.family, cert.verified_signer_bits)


def _sized_issuer(name: str, family: str, bits: int | None) -> tuple[str, int, bool]:
    """Keep the unknown-size tier separate from both measured tiers."""
    if not bits:
        return f"{name} · issuer size unknown", 40, True
    if weak_certificate_key(family, bits):
        return f"{name} · weak issuer key", 0, False
    threshold = _FULL_RSA_BITS if family == "RSA" else _FULL_EC_BITS
    return f"{name} · {bits} bits", 80 if bits >= threshold else 60, False
