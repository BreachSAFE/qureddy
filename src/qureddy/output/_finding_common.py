# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared Finding extraction helpers for SARIF, OCSF, and Nuclei output formats.

Extracted from nuclei_jsonl.py to enable DRY output rendering across formats.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.core.vocabulary import Confidence, Severity

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

# SARIF 2.1.0 level mapping
SEVERITY_TO_SARIF: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}

# OCSF severity_id mapping (1-5)
SEVERITY_TO_OCSF: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}

# OCSF confidence_id mapping (1-3; QuReddy has no "unknown" confidence)
CONFIDENCE_TO_OCSF: dict[Confidence, int] = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}

# Optional Finding fields to extract
OPTIONAL_FIELDS = (
    "algorithm",
    "primitive",
    "parameter_set_identifier",
    "key_size",
    "protocol",
    "protocol_version",
    "negotiated_group",
    "bom_ref",
    "oid",
    "nist_quantum_security_level",
    "classical_security_level",
    "classification_status",
    "runtime",
)


def ike_metadata(finding: Finding) -> dict[str, Any]:
    """Extract IKE-specific fields from a Finding."""
    metadata: dict[str, Any] = {}
    if finding.ike_exchange_mode is not None:
        metadata["ike_exchange_mode"] = finding.ike_exchange_mode.value
    if finding.ike_exchange_modes:
        metadata["ike_exchange_modes"] = [mode.value for mode in finding.ike_exchange_modes]
    if finding.transport is not None:
        metadata["transport"] = finding.transport.value
    if finding.probe_state is not None:
        metadata["probe_state"] = finding.probe_state.value
    if finding.attempt_number is not None:
        metadata["attempt_number"] = finding.attempt_number
    if finding.return_code is not None:
        metadata["return_code"] = finding.return_code
    if finding.duration_ms is not None:
        metadata["duration_ms"] = finding.duration_ms
    if finding.probe_identity is not None:
        metadata["probe_identity"] = finding.probe_identity
    return metadata


def finding_meta(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Extract all Finding fields as flat dict for SARIF properties / OCSF enrichments."""
    meta: dict[str, Any] = {
        "finding_id": finding.id,
        "finding_hash": finding.finding_hash or finding_hash(result.target, finding),
        "asset_id": finding.asset_id,
        "evidence_ids": list(finding.evidence_ids),
        "scan_id": result.scan.scan_id,
        "readiness": finding.readiness.value,
        "confidence": finding.confidence.value,
    }

    # Protocol identifiers
    if finding.protocol_identifiers:
        meta["protocol_identifiers"] = [
            identifier.model_dump(mode="json") for identifier in finding.protocol_identifiers
        ]

    # Optional fields
    for field in OPTIONAL_FIELDS:
        value = getattr(finding, field, None)
        if value is not None:
            meta[field] = value.value if hasattr(value, "value") else value

    # IKE-specific fields
    meta.update(ike_metadata(finding))

    # Target subject (for wallet scans)
    if result.target.subject:
        meta["target_subject"] = result.target.subject

    # QuScore from summary
    if result.summary.quscore:
        meta["quscore"] = result.summary.quscore.score
        meta["quscore_rating"] = result.summary.quscore.rating

    return {k: v for k, v in meta.items() if v is not None}
