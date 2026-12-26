# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared Finding extraction helpers for SARIF, OCSF, and Nuclei output formats.

Finding identity + canonical scoped assessment → shared output metadata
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
    "cvss_score",
    "cvss_metrics",
)


def ike_metadata(finding: Finding) -> dict[str, Any]:
    """Extract IKE-specific fields from a Finding."""
    return finding.model_dump(
        mode="json",
        include={
            "ike_exchange_mode",
            "ike_exchange_modes",
            "transport",
            "probe_state",
            "attempt_number",
            "return_code",
            "duration_ms",
            "probe_identity",
        },
        exclude_none=True,
    )


def finding_meta(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Extract all Finding fields as flat dict for SARIF properties / OCSF enrichments."""
    meta: dict[str, Any] = {
        "finding_id": finding.id,
        "finding_type": finding.finding_type,
        "finding_hash": finding.finding_hash or finding_hash(result.target, finding),
        "asset_id": finding.asset_id,
        "evidence_ids": list(finding.evidence_ids),
        "scan_id": result.scan.scan_id,
        "readiness": finding.readiness.value,
        "confidence": finding.confidence.value,
    }

    meta.update(
        finding.model_dump(
            mode="json", include={*OPTIONAL_FIELDS, "protocol_identifiers"}, exclude_none=True
        )
    )

    # IKE-specific fields
    meta.update(ike_metadata(finding))

    # Target subject (for wallet scans)
    if result.target.subject:
        meta["target_subject"] = result.target.subject

    meta.update(result.quscore_metadata_for(finding))

    return {k: v for k, v in meta.items() if v is not None}
