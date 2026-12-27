# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared finding metadata for JSONL, SARIF, OCSF and Nuclei.

Finding identity + selected facts + scoped assessment → shared metadata
    → JSONL metadata, SARIF properties, OCSF enrichments and namespaced Nuclei meta
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.core.vocabulary import Severity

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

# These fields occupy fixed slots in JSONL, even for unmeasured parameters.
# Keep raw observations and delivery contacts outside the finding exports.
FINDING_FIELDS = (
    "finding_hash",
    "asset_id",
    "evidence_ids",
    "finding_type",
    "readiness",
    "confidence",
    "primitive",
    "algorithm",
    "protocol",
    "protocol_version",
    "runtime",
    "negotiated_group",
    "nist_quantum_security_level",
    "classical_security_level",
    "classification_status",
    "key_size",
    "parameter_set_identifier",
    "oid",
    "protocol_identifiers",
    "ike_exchange_mode",
    "ike_exchange_modes",
    "transport",
    "probe_state",
    "attempt_number",
    "return_code",
    "duration_ms",
    "probe_identity",
    "bom_ref",
)


def finding_meta(
    result: ScanResult, finding: Finding, *, omit_nested_nulls: bool = False
) -> dict[str, Any]:
    """Keep typed finding values, including zero, and the assessment for this subject."""
    # SARIF preserves a null DKIM fingerprint when no key was available.
    # Nuclei omits absent fields even inside the signature assessment.
    meta = finding.model_dump(
        mode="json",
        include={*FINDING_FIELDS, "dkim", "cvss_score", "cvss_metrics"},
        exclude_none=omit_nested_nulls,
    )
    meta["finding_id"] = finding.id
    meta["finding_hash"] = finding_hash(result.target, finding)
    meta["scan_id"] = result.scan.scan_id

    # Target subject (for wallet scans)
    if result.target.subject:
        meta["target_subject"] = result.target.subject

    meta.update(result.quscore_metadata_for(finding))

    return {k: v for k, v in meta.items() if v is not None}
