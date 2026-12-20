# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Parse X.509 key usage and evaluate the ML-DSA subject key restrictions."""

from __future__ import annotations

import re
from types import MappingProxyType
from typing import TYPE_CHECKING

from qureddy.core.algorithm_profile import classify_signature_algorithm
from qureddy.core.certificate import CertificateKeyUsage
from qureddy.core.ids import new_id
from qureddy.core.models import Confidence, Finding, Readiness, Severity
from qureddy.scanners.common.finding_types import FINDING_TYPE_INVALID_ML_DSA_KEY_USAGE

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateObservation
    from qureddy.core.models import Evidence


_KEY_USAGE = re.compile(
    r"^[ \t]*X509v3 Key Usage:(?:[ \t]+critical)?[ \t]*\r?\n"
    r"[ \t]*(?P<bits>[^\r\n]+)$",
    re.MULTILINE,
)
_OPENSSL_BITS = MappingProxyType(
    {
        "Digital Signature": CertificateKeyUsage.DIGITAL_SIGNATURE,
        "Non Repudiation": CertificateKeyUsage.NON_REPUDIATION,
        "Key Encipherment": CertificateKeyUsage.KEY_ENCIPHERMENT,
        "Data Encipherment": CertificateKeyUsage.DATA_ENCIPHERMENT,
        "Key Agreement": CertificateKeyUsage.KEY_AGREEMENT,
        "Certificate Sign": CertificateKeyUsage.KEY_CERT_SIGN,
        "CRL Sign": CertificateKeyUsage.CRL_SIGN,
        "Encipher Only": CertificateKeyUsage.ENCIPHER_ONLY,
        "Decipher Only": CertificateKeyUsage.DECIPHER_ONLY,
    }
)
_PROHIBITED = frozenset(
    {
        CertificateKeyUsage.KEY_ENCIPHERMENT,
        CertificateKeyUsage.DATA_ENCIPHERMENT,
        CertificateKeyUsage.KEY_AGREEMENT,
        CertificateKeyUsage.ENCIPHER_ONLY,
        CertificateKeyUsage.DECIPHER_ONLY,
    }
)


def parse_key_usage(text: str) -> tuple[CertificateKeyUsage, ...] | None:
    """Keep observed key usage bits in wire order. Omit absent or unreadable values."""
    match = _KEY_USAGE.search(text)
    if match is None:
        return None
    try:
        return tuple(_OPENSSL_BITS[part.strip()] for part in match["bits"].split(","))
    except KeyError:
        return None


def _prohibited_bits(certificate: CertificateObservation) -> list[str]:
    """Return the prohibited bits in the order reported by OpenSSL."""
    return [bit.value for bit in certificate.key_usage or () if bit in _PROHIBITED]


def key_usage_findings(
    evidence: Evidence, certificate: CertificateObservation
) -> tuple[Finding, ...]:
    """Apply RFC 9881 section 5 to the subject key, independently of the issuer."""
    profile = classify_signature_algorithm(certificate.public_key_algorithm or "")
    if profile is None or profile.family != "ML-DSA":
        return ()
    prohibited = _prohibited_bits(certificate)
    if not prohibited:
        return ()
    return (
        Finding(
            id=new_id("finding"),
            asset_id=evidence.asset_id,
            evidence_ids=(evidence.id,),
            rule_id=FINDING_TYPE_INVALID_ML_DSA_KEY_USAGE,
            finding_type=FINDING_TYPE_INVALID_ML_DSA_KEY_USAGE,
            title="Prohibited key usage on an ML-DSA certificate",
            description=(
                f"Certificate subject={certificate.subject!r} uses {certificate.public_key_algorithm} "
                f"with prohibited key usage bits {', '.join(prohibited)}."
            ),
            severity=Severity.HIGH,
            readiness=Readiness.NOT_APPLICABLE,
            confidence=Confidence.HIGH,
            runtime=evidence.runtime,
            algorithm=certificate.public_key_algorithm,
            references=("https://www.rfc-editor.org/rfc/rfc9881.html#section-5",),
            remediation="Reissue the certificate with only the required signature usages.",
        ),
    )
