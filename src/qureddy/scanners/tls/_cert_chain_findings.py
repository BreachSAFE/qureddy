# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Certificate chain-link finding builders."""

from __future__ import annotations

from collections.abc import Sequence
from itertools import pairwise
from typing import TYPE_CHECKING

from qureddy.core.certificate_usage import ML_KEM_LEVELS
from qureddy.core.ids import new_id
from qureddy.core.models import Asset, Evidence, Finding, Readiness, Severity
from qureddy.core.signatures import classify_pqc_signature
from qureddy.scanners.common.finding_types import FINDING_TYPE_CERTIFICATE_CHAIN_MISMATCH

if TYPE_CHECKING:
    from qureddy.scanners.tls.cert_probe import CertificateInfo


def chain_link_findings(
    asset: Asset,
    records: Sequence[tuple[Evidence, CertificateInfo]],
) -> tuple[Finding, ...]:
    """Return per-certificate findings plus link findings for an ordered chain."""
    findings: list[Finding] = []
    for (child_evidence, child), (_parent_evidence, parent) in pairwise(records):
        if child.issuer == parent.subject:
            continue
        findings.append(
            _finding_copy(
                _finding_seed(asset, child_evidence, child),
                rule_id="tls.cert.chain_mismatch",
                finding_type=FINDING_TYPE_CERTIFICATE_CHAIN_MISMATCH,
                title="Certificate chain issuer mismatch",
                description=(
                    f"Certificate {child.subject!r} names issuer {child.issuer!r}, "
                    f"but the next chain certificate is {parent.subject!r}."
                ),
                severity=Severity.HIGH,
                readiness=Readiness.CLASSICALLY_WEAK,
            )
        )
    return tuple(findings)


def malformed_certificate_finding(asset: Asset, evidence: Evidence, reason: str) -> Finding:
    """Build a finding for a certificate file that could not produce metadata."""
    return _finding_copy(
        _finding_seed(asset, evidence, None),
        rule_id="tls.cert.malformed",
        finding_type="tls.cert.malformed",
        title="Malformed certificate",
        description=f"The certificate could not be safely classified: {reason}.",
        severity=Severity.HIGH,
        readiness=Readiness.UNKNOWN,
    )


def _finding_seed(asset: Asset, evidence: Evidence, certificate: CertificateInfo | None) -> Finding:
    """Create a minimal finding template while preserving the evidence contract."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id="tls.cert.observed",
        finding_type="tls.cert.observed",
        title="Certificate observed",
        description=(
            f"Certificate subject={certificate.subject!r} was observed."
            if certificate is not None
            else "Certificate metadata was not safely classified."
        ),
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=evidence.confidence,
        runtime=evidence.runtime,
    )


def _finding_copy(
    template: Finding,
    *,
    rule_id: str,
    finding_type: str,
    title: str,
    description: str,
    severity: Severity,
    readiness: Readiness,
) -> Finding:
    """Copy a finding while changing only rule-specific classification fields."""
    # A new rule must rerun Finding's CWE mapping before hashing and projection.
    return Finding.model_validate(
        {
            **template.model_dump(),
            "id": new_id("finding"),
            "rule_id": rule_id,
            "finding_type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "readiness": readiness,
        }
    )


def subject_finding(finding: Finding, cert: CertificateInfo) -> Finding:
    """Replace issuer metadata with the subject key before canonical classification."""
    pq = classify_pqc_signature(cert.public_key_oid or "")
    kem = cert.public_key_oid in ML_KEM_LEVELS
    primitive = "kem" if kem else "signature" if pq else None
    return finding.model_copy(
        update={
            "algorithm": cert.public_key_algorithm,
            "primitive": primitive,
            "parameter_set_identifier": cert.public_key_algorithm if primitive else None,
            "key_size": cert.public_key_bits,
            "oid": cert.public_key_oid,
            "nist_quantum_security_level": None,
            "classical_security_level": None,
            "classification_status": None,
        }
    )
