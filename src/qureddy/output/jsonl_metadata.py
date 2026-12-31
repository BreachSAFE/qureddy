# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared finding metadata → ordered JSONL fields and separate classification."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.output._finding_common import FINDING_FIELDS, finding_meta

if TYPE_CHECKING:
    from qureddy.core.models import Finding
    from qureddy.output.index import RenderIndex


def _optional_fields(meta: dict[str, Any], *, email: bool) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    # Only mail can have distinct grades per finding in one report.
    if email:
        fields.update((key, value) for key, value in meta.items() if key.startswith("quscore"))
    for key in ("dkim", "certificate_pem_by_evidence"):
        if key in meta:
            fields[key] = meta[key]
    return fields


def finding_metadata(index: RenderIndex, finding: Finding) -> dict[str, Any]:
    """Preserve JSONL's null scalars, empty arrays and delivery-specific grades."""
    result = index.result
    meta = finding_meta(index, finding)
    fields = {"finding_id": meta["finding_id"]}
    fields.update(_optional_fields(meta, email=result.target.scheme == "email"))
    meta.setdefault("protocol_identifiers", [])
    meta.setdefault("ike_exchange_modes", [])
    fields.update((key, meta.get(key)) for key in FINDING_FIELDS)
    fields.update(
        cwe_ids=list(finding.cwe_ids),
        scan_id=meta["scan_id"],
        scanner_version=result.scan.scanner_version,
    )
    return fields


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
