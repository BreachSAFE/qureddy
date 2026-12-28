# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Resolve an observed leaf's signature and the key that actually signed it."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .certificate_identity import parse_public_certificate
from .crypto_oids import certificate_algorithm_matches
from .signatures import classify_pqc_signature

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from cryptography import x509


def _signer(leaf: x509.Certificate, pem: str) -> str | None:
    """Verify direct issuance only. Trust and validity have separate checks."""
    try:
        issuer = parse_public_certificate(pem)
        leaf.verify_directly_issued_by(issuer)
        key = issuer.public_key()
    except InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError, OverflowError:
        return None
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA-{key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA-{key.key_size}"
    return None


def _unverified_label(signature: str) -> str:
    """An issuer digest carries no modulus or curve size."""
    upper = signature.upper()
    if "ECDSA" in upper or "RSA" in upper:
        family = "ECDSA" if "ECDSA" in upper else "RSA"
        return f"{family} (issuer size unknown)"
    return upper if upper in {"LMS", "XMSS"} else f"{signature} (unscored)"


def _verified_label(parsed: x509.Certificate, issuers: Sequence[str]) -> str | None:
    """Try the captured chain in wire order, including a possible self-signature."""
    for candidate in issuers:
        if label := _signer(parsed, candidate):
            return label
    return None


def signature_label(
    signature: str, certificate: Mapping[str, object], issuers: Sequence[str]
) -> str | None:
    """Size classical issuers from verified keys. PQ parameter sets have distinct OIDs."""
    pem = certificate.get("pem")
    parsed = None
    if isinstance(pem, str) and pem:
        try:
            parsed = parse_public_certificate(pem)
        except ValueError:
            return None
        if not certificate_algorithm_matches(
            signature, parsed.signature_algorithm_oid.dotted_string
        ):
            return None
    if pq := classify_pqc_signature(signature):
        return pq[0]
    if parsed and (label := _verified_label(parsed, issuers)):
        return label
    return _unverified_label(signature)
