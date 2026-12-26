# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Presented or offline PEM -> subject key constraints -> evidence-linked usage finding."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from qureddy.core.certificate_usage import usage_assessment
from qureddy.core.vocabulary import Readiness, Severity
from qureddy.scanners.tls._cert_chain_findings import _finding_copy, _finding_seed, subject_finding

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateObservation
    from qureddy.core.models import Asset, Evidence, Finding


def _extension[T: x509.ExtensionType](
    extensions: x509.Extensions, kind: type[T]
) -> x509.Extension[T] | None:
    """Absence is meaningful. Other decoding failures belong to the whole observation."""
    try:
        return extensions.get_extension_for_class(kind)
    except x509.ExtensionNotFound:
        return None


def _usage_names(bits: x509.KeyUsage) -> tuple[str, ...]:
    """Use RFC 5280 §4.2.1.3 bit names and avoid undefined direction accessors."""
    enabled = {
        "digitalSignature": bits.digital_signature,
        "nonRepudiation": bits.content_commitment,
        "keyEncipherment": bits.key_encipherment,
        "dataEncipherment": bits.data_encipherment,
        "keyAgreement": bits.key_agreement,
        "keyCertSign": bits.key_cert_sign,
        "cRLSign": bits.crl_sign,
        "encipherOnly": bits.key_agreement and bits.encipher_only,
        "decipherOnly": bits.key_agreement and bits.decipher_only,
    }
    return tuple(name for name, present in enabled.items() if present)


def _signature_hash(parsed: x509.Certificate) -> str | None:
    """Read the digest from issuer signature parameters, including RSASSA-PSS."""
    try:
        digest = parsed.signature_hash_algorithm
    except UnsupportedAlgorithm, ValueError:
        return None
    return digest.name if digest else None


def read_usage(cert: CertificateObservation, pem: str) -> CertificateObservation:
    """Read the SPKI OID even when the library cannot instantiate the key type."""
    try:
        parsed = x509.load_pem_x509_certificate(pem.encode("ascii"))
        cert = cert.model_copy(
            update={
                "public_key_oid": parsed.public_key_algorithm_oid.dotted_string,
                "signature_hash": _signature_hash(parsed),
            }
        )
        extensions = parsed.extensions
        ku = _extension(extensions, x509.KeyUsage)
        eku = _extension(extensions, x509.ExtendedKeyUsage)
        basic = _extension(extensions, x509.BasicConstraints)
        return cert.model_copy(
            update={
                "usage_readable": True,
                "key_usage": _usage_names(ku.value) if ku else None,
                "extended_key_usage": tuple(x.dotted_string for x in eku.value) if eku else None,
                "is_ca": basic.value.ca if basic else None,
                "basic_constraints_critical": basic.critical if basic else None,
                "path_length_constraint": basic.value.path_length if basic else None,
            }
        )
    except (
        ValueError,
        OverflowError,
        TypeError,
        UnsupportedAlgorithm,
        x509.DuplicateExtension,
        x509.InvalidVersion,
        x509.UnsupportedGeneralNameType,
    ):
        return cert.model_copy(update={"usage_readable": False})


def usage_finding(asset: Asset, row: Evidence) -> Finding | None:
    """Attribute an incompatible use to the subject key, independently of its signer."""
    observed = row.certificate_record
    if observed is None:
        return None
    purpose, state, detail = usage_assessment(observed.public_details())
    if state != "fail":
        return None
    finding = _finding_copy(
        _finding_seed(asset, row, row.certificate_record),
        rule_id="cert.key_usage.incompatible",
        finding_type="cert.key_usage.incompatible",
        title="Incompatible certificate key usage",
        description=f"{purpose}. {detail}",
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )
    return subject_finding(finding, observed).model_copy(
        update={
            "protocol": row.protocol,
            "remediation": "Reissue the certificate with uses compatible with its subject key and role.",
        }
    )
