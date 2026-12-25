# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical finding and scoped email grade -> JSONL metadata and classification."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


def _email_metadata(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """A signature's verdict and its delivery grade answer independent questions."""
    fields: dict[str, Any] = {}
    if result.target.scheme == "email":
        fields.update(result.quscore_metadata_for(finding))
    if finding.dkim:
        fields["dkim"] = finding.dkim.model_dump(mode="json")
    return fields


def finding_metadata(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Project QuReddy-specific finding metadata for the JSONL contract."""
    return {
        "finding_id": finding.id,
        **_email_metadata(result, finding),
        "finding_hash": finding.finding_hash or finding_hash(result.target, finding),
        "asset_id": finding.asset_id,
        "evidence_ids": list(finding.evidence_ids),
        "finding_type": finding.finding_type,
        "readiness": finding.readiness.value,
        "confidence": finding.confidence.value,
        "primitive": finding.primitive,
        "algorithm": finding.algorithm,
        "protocol": finding.protocol,
        "protocol_version": finding.protocol_version,
        "runtime": finding.runtime,
        "negotiated_group": finding.negotiated_group,
        "nist_quantum_security_level": finding.nist_quantum_security_level,
        "classical_security_level": finding.classical_security_level,
        "classification_status": _enum_value(finding.classification_status),
        "key_size": finding.key_size,
        "parameter_set_identifier": finding.parameter_set_identifier,
        "oid": finding.oid,
        "protocol_identifiers": [
            identifier.model_dump(mode="json") for identifier in finding.protocol_identifiers
        ],
        "ike_exchange_mode": _enum_value(finding.ike_exchange_mode),
        "ike_exchange_modes": [_enum_value(mode) for mode in finding.ike_exchange_modes],
        "transport": _enum_value(finding.transport),
        "probe_state": _enum_value(finding.probe_state),
        "attempt_number": finding.attempt_number,
        "return_code": finding.return_code,
        "duration_ms": finding.duration_ms,
        "probe_identity": finding.probe_identity,
        "bom_ref": finding.bom_ref,
        "cwe_ids": list(finding.cwe_ids),
        "scan_id": result.scan.scan_id,
        "scanner_version": result.scan.scanner_version,
    }


def _enum_value(value: Any) -> Any:
    """Return an enum value without branching at every metadata field."""
    return getattr(value, "value", None)


def finding_classification(finding: Finding) -> dict[str, Any]:
    """Project standard classification fields with absent values omitted."""
    values = {
        "oid": finding.oid,
        "nist-quantum-security-level": finding.nist_quantum_security_level,
        "cwe-id": list(finding.cwe_ids) if finding.cwe_ids else None,
        "cvss-metrics": finding.cvss_metrics,
        "cvss-score": finding.cvss_score,
    }
    return {key: value for key, value in values.items() if value is not None}
