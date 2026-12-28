# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Conformance matrix for offline certificate finding rules (#1410)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from qureddy.core.certificate import CertificateDetails, CertificateObservation, parse_openssl_date
from qureddy.core.models import Asset, Evidence, ObservationType
from qureddy.scanners.tls._cert_findings import (
    findings_from_certificate,
    findings_from_certificate_chain,
    malformed_certificate_finding,
)

_NOW = datetime(2026, 9, 6, tzinfo=UTC)


def _asset() -> Asset:
    return Asset(
        id="asset-cert",
        asset_type="x509.certificate.file",
        locator="cert:///tmp/leaf.pem",
        display_name="leaf.pem",
        protocol="cert",
    )


def _fixture_details(certificate: CertificateObservation) -> CertificateDetails:
    """Model parser output for malformed dates and signatures absent from the PEM fixtures."""
    start = parse_openssl_date(certificate.not_before)
    end = parse_openssl_date(certificate.not_after)
    return CertificateDetails(
        subject=certificate.subject,
        issuer=certificate.issuer,
        not_valid_before=start.isoformat() if start else None,
        not_valid_after=end.isoformat() if end else None,
        serial_number=certificate.serial,
        signature_algorithm=certificate.signature_algorithm,
        public_key_algorithm=certificate.public_key_algorithm,
        public_key_bits=certificate.public_key_bits,
        is_self_signed=certificate.is_self_signed,
        is_post_quantum_signature=certificate.is_post_quantum_signature,
        certificate_role=certificate.certificate_role,
        is_ca=certificate.is_ca,
    )


def _evidence(
    identifier: str = "evidence-cert", *, certificate: CertificateObservation | None = None
) -> Evidence:
    """Pair each parsed observation with the public facts consumed by hygiene rules."""
    details = _fixture_details(certificate) if certificate else None
    return Evidence(
        id=identifier,
        asset_id="asset-cert",
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="fixture",
        protocol="cert",
        algorithm=details.signature_algorithm if details else None,
        certificate=details,
    )


def _certificate(**updates: object) -> CertificateObservation:
    values: dict[str, object] = {
        "subject": "CN=Leaf",
        "issuer": "CN=Intermediate",
        "not_before": "Jan 1 00:00:00 2026 GMT",
        "not_after": "Jan 1 00:00:00 2027 GMT",
        "serial": "01",
        "signature_algorithm": "sha256WithRSAEncryption",
        "public_key_summary": "Public-Key: (2048 bit)",
        "public_key_algorithm": "rsaEncryption",
        "public_key_bits": 2048,
        "is_self_signed": False,
        "is_post_quantum_signature": False,
        "certificate_role": "leaf",
        "is_ca": False,
    }
    values.update(updates)
    return CertificateObservation.model_validate(values)


@pytest.mark.parametrize(
    ("updates", "rule_id"),
    [
        ({"not_after": "Jan 1 00:00:00 2026 GMT"}, "tls.cert.expired"),
        ({"not_before": "Jan 1 00:00:00 2027 GMT"}, "tls.cert.not_yet_valid"),
        ({"not_after": "not-an-openssl-date"}, "tls.cert.malformed"),
        ({"signature_algorithm": "sha1WithRSAEncryption"}, "tls.cert.weak_signature_algorithm"),
        (
            {"public_key_algorithm": "rsaEncryption", "public_key_bits": 1024},
            "tls.cert.weak_key",
        ),
        ({"is_ca": True, "certificate_role": "leaf"}, "tls.cert.unsafe_ca_constraints"),
    ],
)
def test_certificate_hygiene_matrix_emits_stable_rule_ids(
    updates: dict[str, object], rule_id: str
) -> None:
    certificate = _certificate(**updates)
    findings = findings_from_certificate(
        _asset(), _evidence(certificate=certificate), certificate, now=_NOW
    )

    matched = [finding for finding in findings if finding.rule_id == rule_id]
    assert len(matched) == 1
    assert matched[0].evidence_ids == ("evidence-cert",)
    assert all(finding.id for finding in findings)


@pytest.mark.parametrize(
    ("role", "self_signed", "expected_rule"),
    [
        ("leaf", False, "tls.cert.role.leaf"),
        ("intermediate", False, "tls.cert.role.intermediate"),
        ("ca", False, "tls.cert.role.ca"),
        ("ca", True, "tls.cert.role.root"),
        ("root", True, "tls.cert.role.root"),
    ],
)
def test_certificate_role_classification_is_explicit(
    role: str, self_signed: bool, expected_rule: str
) -> None:
    certificate = _certificate(
        certificate_role=role, is_self_signed=self_signed, is_ca=role != "leaf"
    )
    findings = findings_from_certificate(
        _asset(), _evidence(certificate=certificate), certificate, now=_NOW
    )

    assert expected_rule in {finding.rule_id for finding in findings}


def test_chain_mismatch_is_attached_to_the_child_certificate() -> None:
    leaf = _certificate(issuer="CN=Missing Intermediate", source_path="/pki/leaf.pem")
    parent = _certificate(
        subject="CN=Actual Intermediate",
        issuer="CN=Root",
        certificate_role="intermediate",
        is_ca=True,
        source_path="/pki/intermediate.pem",
    )
    records = (
        (_evidence("evidence-leaf", certificate=leaf), leaf),
        (_evidence("evidence-parent", certificate=parent), parent),
    )

    findings = findings_from_certificate_chain(_asset(), records, now=_NOW)
    mismatches = [finding for finding in findings if finding.rule_id == "tls.cert.chain_mismatch"]

    assert len(mismatches) == 1
    assert mismatches[0].evidence_ids == ("evidence-leaf",)


def test_malformed_file_finding_preserves_evidence_identity() -> None:
    finding = malformed_certificate_finding(_asset(), _evidence(), "invalid DER")

    assert finding.rule_id == "tls.cert.malformed"
    assert finding.finding_type == "tls.cert.malformed"
    assert finding.evidence_ids == ("evidence-cert",)
