# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical summary and coverage → one trailing native JSONL record."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.output.index import in_wire_order
from qureddy.output.jsonl_ike import ike_dependency_status, ike_probe_records

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def _interpretation_record(result: ScanResult) -> dict[str, Any] | None:
    """Build the interpretation sub-record when all required fields exist."""
    interpretation = result.summary.interpretation
    if interpretation is None or interpretation.display is None:
        return None
    evaluation = interpretation.display.evaluation
    if evaluation is None:
        return None
    return {
        "effective": interpretation.effective.value,
        "headline": interpretation.headline,
        "recommended_action": interpretation.recommended_action,
        "evidence_refs": list(interpretation.evidence_refs),
        "overall_status": interpretation.display.overall_status,
        "quantum_protection": interpretation.display.quantum_protection,
        "future_quantum_risk": interpretation.display.future_quantum_risk,
        "current_hygiene": interpretation.display.current_hygiene,
        "evaluation": {
            "summary": evaluation.summary,
            "hndl_risk": evaluation.hndl_risk,
            "protection": evaluation.protection,
            "hardening": evaluation.hardening,
            "recommended_action": evaluation.recommended_action,
            "observed_facts": list(evaluation.observed_facts),
        },
        "hndl_exposure": interpretation.hndl_exposure.value,
        "hygiene_status": interpretation.hygiene_status.value,
        "axes": {name: value.value for name, value in interpretation.axes.model_dump().items()},
        "reason_codes": list(interpretation.reason_codes),
        "policy_id": interpretation.policy_id,
        "policy_version": interpretation.policy_version,
    }


def _certificate_chain(result: ScanResult) -> list[dict[str, Any]]:
    """Retain server order and canonical positions on the JSONL summary."""
    return [
        cert.model_dump(mode="json")
        for item in in_wire_order(result).evidence
        if (cert := item.certificate) is not None and cert.chain is not None
    ]


def _assessment_fields(result: ScanResult) -> dict[str, Any]:
    """A scoped score can carry a limitation alongside the attributed factors."""
    fields = result.summary.model_dump(mode="json", include={"delivery_scores", "policy_score"})
    if result.summary.quscore is not None:
        fields["quscore"] = result.summary.quscore.model_dump(mode="json")
    if result.summary.quscore_reason is not None:
        fields["quscore_reason"] = result.summary.quscore_reason
    return fields


def _scope_fields(result: ScanResult) -> dict[str, Any]:
    """Preserve measured bounds and protocol evidence only when supplied."""
    record: dict[str, Any] = result.target.transport_fields()
    # An inventory can contain certificate occurrences without any finding.
    if result.target.scheme in {"cert", "dns", "email"}:
        record[f"{result.target.scheme}_evidence"] = [
            item.model_dump(mode="json") for item in result.evidence
        ]
    record.update(
        result.summary.model_dump(
            mode="json", include={"nist_levels", "signature_exposure", "truncated"}
        )
    )
    chain = _certificate_chain(result)
    if chain:
        record["certificate_chain"] = chain
    if result.target.scheme == "ike":
        record["ike_probes"] = ike_probe_records(result)
        record["ike_dependency_status"] = ike_dependency_status(result)
    return record


def summary_record(result: ScanResult) -> dict[str, Any]:
    """Project the canonical scan summary into one deterministic JSONL record."""
    highest_severity = result.summary.highest_severity
    failure_category = result.summary.failure_category
    record: dict[str, Any] = {
        "type": "scan_summary",
        "info": {
            "name": f"{result.scan.scanner_name} scan summary",
            "severity": highest_severity.value if highest_severity is not None else "info",
        },
        "schema_version": result.schema_version,
        "scan_id": result.scan.scan_id,
        "scanner": result.scan.scanner_name,
        "scanner_version": result.scan.scanner_version,
        "status": result.scan.status,
        "target": result.target.locator,
        "readiness": result.summary.readiness.value,
        "nist_quantum_security_levels": result.summary.nist_quantum_security_levels,
        "nist_quantum_security_level_max": result.summary.nist_quantum_security_level_max,
        "highest_severity": highest_severity.value if highest_severity is not None else None,
        "finding_count": result.summary.finding_count,
        "starttls_mode": (
            result.target.starttls_mode.value if result.target.starttls_mode is not None else None
        ),
        "failure_category": failure_category.value if failure_category is not None else None,
        "coverage": [receipt.model_dump(mode="json") for receipt in result.coverage],
        "interpretation": _interpretation_record(result),
    }
    if result.scan.duration_ms is not None:
        record["duration_ms"] = result.scan.duration_ms
    # Untimed runs can record zero attempts. An unset count defaults to one.
    if "total_attempts" in result.scan.model_fields_set:
        record["total_attempts"] = result.scan.total_attempts
    record.update(_assessment_fields(result))
    record.update(_scope_fields(result))
    return record
