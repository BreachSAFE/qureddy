# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical IKE evidence -> path-free probe rows in the JSONL summary."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, ScanResult


def ike_summary_fields(result: ScanResult) -> dict[str, Any]:
    """Keep current installed sessions out of the probe list and its attempt count."""
    record = {
        "ike_probes": ike_probe_records(result),
        "ike_dependency_status": ike_dependency_status(result),
    }
    installed = [
        {
            "evidence_id": row.id,
            "protocol_version": row.protocol_version,
            **row.ike_installed.model_dump(),
        }
        for row in result.evidence
        if row.ike_installed
    ]
    if installed:
        record["ike_installed"] = installed
    return record


def ike_probe_records(result: ScanResult) -> list[dict[str, Any]]:
    """Preserve typed IKE probe rows in the line-oriented scan summary."""
    return [_ike_probe_record(evidence) for evidence in result.evidence if _is_ike_probe(evidence)]


def _is_ike_probe(evidence: Evidence) -> bool:
    """Select IKE rows with a typed exchange mode."""
    return evidence.protocol == "ike" and evidence.ike_exchange_mode is not None


def _ike_probe_record(evidence: Evidence) -> dict[str, Any]:
    """Serialize one selected IKE probe without changing its optional fields."""
    mode = evidence.ike_exchange_mode
    if mode is None:  # pragma: no cover - guarded by _is_ike_probe
        raise ValueError("IKE probe has no exchange mode")
    return {
        "evidence_id": evidence.id,
        **({"ike_session": evidence.ike_session.model_dump()} if evidence.ike_session else {}),
        "evidence_type": evidence.evidence_type,
        "observation_type": evidence.observation_type.value,
        "confidence": evidence.confidence.value,
        "algorithm": evidence.algorithm,
        **(
            {"ike_notify_code": evidence.ike_notify_code}
            if evidence.ike_notify_code is not None
            else {}
        ),
        "ike_exchange_mode": mode.value,
        "transport": _enum_value(evidence.transport),
        "probe_state": _enum_value(evidence.probe_state),
        "failure_category": _enum_value(evidence.failure_category),
        "attempt_number": evidence.attempt_number,
        "return_code": evidence.return_code,
        "duration_ms": evidence.duration_ms,
        "probe_identity": evidence.probe_identity,
    }


def _enum_value(value: Any) -> Any:
    """Return an optional enum's serialized value."""
    return getattr(value, "value", None)


def ike_dependency_status(result: ScanResult) -> list[dict[str, Any]]:
    """Project IKE dependency outcomes without changing the canonical model."""
    return [
        {
            "name": dependency.name,
            "status": "failed" if dependency.failure_category is not None else "available",
            "failure_category": (
                dependency.failure_category.value
                if dependency.failure_category is not None
                else None
            ),
        }
        for dependency in result.dependencies
    ]
