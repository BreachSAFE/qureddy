# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Project the extended Prisma columns from typed, public report fields.

    Finding + linked evidence + scoped score → row fields and optional certificate
    Target + scan + summary         → fields shared by every row

The CSV writer supplies empty cells for absent groups. Explicit field selection
keeps internal certificate data and other unexported attributes out of the CSV.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence, Finding, ReportTarget, ScanMetadata, ScanSummary


def _serialize(value: object) -> str:
    """Keep nulls distinct from false and zero in the flat representation."""
    if value is None:
        return ""
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return " ".join(_serialize(item) for item in value)
    return str(value)


def _shared_fields(item: Evidence | Finding) -> dict[str, str]:
    """Only columns shared with a finding receive the evidence_ prefix on evidence."""
    return {
        "asset_id": item.asset_id,
        "confidence": _serialize(item.confidence),
        "runtime": _serialize(item.runtime),
        "algorithm": _serialize(item.algorithm),
        "primitive": _serialize(item.primitive),
        "parameter_set_identifier": _serialize(item.parameter_set_identifier),
        "protocol": item.protocol,
        "protocol_version": _serialize(item.protocol_version),
        "negotiated_group": _serialize(item.negotiated_group),
        "oid": _serialize(item.oid),
        "nist_quantum_security_level": _serialize(item.nist_quantum_security_level),
        "classical_security_level": _serialize(item.classical_security_level),
        "classification_status": _serialize(item.classification_status),
        "ike_exchange_mode": _serialize(item.ike_exchange_mode),
        "transport": _serialize(item.transport),
        "probe_state": _serialize(item.probe_state),
        "attempt_number": _serialize(item.attempt_number),
        "return_code": _serialize(item.return_code),
        "duration_ms": _serialize(item.duration_ms),
        "probe_identity": _serialize(item.probe_identity),
        "protocol_identifiers": _serialize(item.protocol_identifiers),
    }


def finding_fields(finding: Finding) -> dict[str, str]:
    """Preserve all evidence references even though only one observation is expanded."""
    return _shared_fields(finding) | {
        "finding_id": finding.id,
        "finding_hash": _serialize(finding.finding_hash),
        "evidence_ids": _serialize(finding.evidence_ids),
        "rule_id": finding.rule_id,
        "finding_type": finding.finding_type,
        "title": finding.title,
        "severity": _serialize(finding.severity),
        "readiness": _serialize(finding.readiness),
        "key_size": _serialize(finding.key_size),
        "bom_ref": _serialize(finding.bom_ref),
        "ike_exchange_modes": _serialize(finding.ike_exchange_modes),
        "cwe_ids": _serialize(finding.cwe_ids),
        "references": _serialize(finding.references),
        "remediation": _serialize(finding.remediation),
        "cvss_score": _serialize(finding.cvss_score),
        "cvss_metrics": _serialize(finding.cvss_metrics),
    }


def evidence_fields(item: Evidence | None) -> dict[str, str]:
    """Expand the primary evidence, leaving missing observations blank."""
    if item is None:
        return {}
    return {
        **{f"evidence_{name}": value for name, value in _shared_fields(item).items()},
        "evidence_id": item.id,
        "evidence_identity_hash": _serialize(item.identity_hash),
        "evidence_type": item.evidence_type,
        "observation_type": _serialize(item.observation_type),
        "evidence_source": item.source,
        "cipher_suite": _serialize(item.cipher_suite),
        "handshake_signature": _serialize(item.handshake_signature),
        "handshake_hash": _serialize(item.handshake_hash),
        "key_bits": _serialize(item.key_bits),
        "public_key": _serialize(item.public_key),
        "public_key_format": _serialize(item.public_key_format),
        "server_software": _serialize(item.server_software),
        "server_version": _serialize(item.server_version),
        "probe_role": _serialize(item.probe_role),
        "expected_group": _serialize(item.expected_group),
        "ike_group_id": _serialize(item.ike_group_id),
        "probe_result": _serialize(item.probe_result),
        "failure_category": _serialize(item.failure_category),
        "notes": _serialize(item.notes),
        **_certificate_fields(item.certificate),
    }


def _certificate_fields(cert: CertificateDetails | None) -> dict[str, str]:
    if cert is None:
        return {}
    chain = cert.chain
    return {
        "certificate_subject": cert.subject,
        "certificate_issuer": cert.issuer,
        "certificate_not_valid_before": _serialize(cert.not_valid_before),
        "certificate_not_valid_after": _serialize(cert.not_valid_after),
        "certificate_serial_number": cert.serial_number,
        "certificate_signature_algorithm": cert.signature_algorithm,
        "certificate_public_key_algorithm": _serialize(cert.public_key_algorithm),
        "certificate_public_key_bits": _serialize(cert.public_key_bits),
        "certificate_is_self_signed": _serialize(cert.is_self_signed),
        "certificate_is_post_quantum_signature": _serialize(cert.is_post_quantum_signature),
        "certificate_role": _serialize(cert.certificate_role),
        "certificate_chain_wire_index": _serialize(chain.wire_index) if chain else "",
        "certificate_chain_display_index": _serialize(chain.display_index) if chain else "",
        "certificate_chain_root_status": _serialize(chain.root_status) if chain else "",
    }


def target_fields(target: ReportTarget) -> dict[str, str]:
    """Leave transport details blank for targets without an endpoint."""
    return {
        "target_original_input": target.original_input,
        "target_host": target.host,
        "target_port": _serialize(target.port),
        "target_sni": _serialize(target.sni),
        "target_scheme": target.scheme,
        "target_starttls_mode": _serialize(target.starttls_mode),
        "target_subject": _serialize(target.subject),
        "target_locator": target.locator,
    }


def scan_fields(scan: ScanMetadata) -> dict[str, str]:
    """Keep scan timestamps and optional build provenance together."""
    prov = scan.provenance
    return {
        "scan_id": scan.scan_id,
        "scan_started_at": scan.started_at.isoformat(),
        "scan_completed_at": scan.completed_at.isoformat(),
        "scanner_name": scan.scanner_name,
        "scanner_version": scan.scanner_version,
        "scan_status": scan.status,
        "scan_transport_mode": _serialize(scan.transport_mode),
        "scan_starttls_mode": _serialize(scan.starttls_mode),
        "scan_total_attempts": str(scan.total_attempts),
        "provenance_distribution": prov.distribution if prov else "",
        "provenance_source_revision": _serialize(prov.source_revision) if prov else "",
        "provenance_source_dirty": _serialize(prov.source_dirty) if prov else "",
        "provenance_container_digest": _serialize(prov.container_digest) if prov else "",
    }


def summary_fields(summary: ScanSummary) -> dict[str, str]:
    """Project the fields shared by all findings in this scan."""
    levels = summary.nist_levels
    return {
        "summary_target": summary.target,
        "summary_finding_count": str(summary.finding_count),
        "summary_highest_severity": _serialize(summary.highest_severity),
        "summary_readiness": _serialize(summary.readiness),
        "summary_transport_mode": _serialize(summary.transport_mode),
        "summary_starttls_mode": _serialize(summary.starttls_mode),
        "nist_levels_negotiated": _serialize(levels.negotiated) if levels else "",
        "nist_levels_best_offered": _serialize(levels.best_offered) if levels else "",
        "nist_levels_floor": _serialize(levels.floor) if levels else "",
        "nist_quantum_security_levels": _serialize(summary.nist_quantum_security_levels),
        "nist_quantum_security_level_max": _serialize(summary.nist_quantum_security_level_max),
        "summary_failure_category": _serialize(summary.failure_category),
    }


def score_fields(quscore: dict[str, str | int]) -> dict[str, str]:
    """Keep unassessed policy rows distinct from a numeric SMTP delivery grade."""
    return {
        "quscore_score": _serialize(quscore.get("quscore")),
        "quscore_rating": _serialize(quscore.get("quscore_rating")),
        "quscore_reason": _serialize(quscore.get("quscore_reason")),
    }
