# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CycloneDX annotation and subject-scoped finding projection."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.output.cbom_assets import ENDPOINT_REF, algorithm_ref, protocol_ref
from qureddy.output.cbom_cipher import decompose_cipher_suite
from qureddy.output.cbom_components import certificate_component_ref
from qureddy.scanners.common.finding_types import FINDING_TYPE_INVALID_ML_DSA_KEY_USAGE

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


# CycloneDX requires annotation.timestamp; reproducible mode pins it to the
# Unix epoch so identical scans produce byte-identical output (#162).
_REPRODUCIBLE_TIMESTAMP = "1970-01-01T00:00:00+00:00"


def finding_annotations(
    result: ScanResult, *, reproducible: bool
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, str]]]]:
    """Build native finding annotations and finding-scoped properties (#1243)."""
    timestamp = _REPRODUCIBLE_TIMESTAMP if reproducible else result.scan.completed_at.isoformat()
    annotations: list[dict[str, Any]] = []
    verdicts: dict[str, list[dict[str, str]]] = {}
    finding_keys: dict[str, int] = {}
    evidence_keys = _stable_evidence_keys(result)
    certificate_refs = _certificate_refs(result)
    for finding in result.findings:
        subject = _finding_subject_ref(finding, certificate_refs)
        base_key = finding_hash(result.target, finding)
        duplicate_number = finding_keys.get(base_key, 0)
        finding_keys[base_key] = duplicate_number + 1
        finding_key = base_key if duplicate_number == 0 else f"{base_key}-{duplicate_number:02d}"
        annotations.append(
            _finding_annotation(result, finding, subject, finding_key, evidence_keys, timestamp)
        )
        subject_properties = verdicts.setdefault(subject, [])
        prefix = f"qureddy:finding.{finding_key}."
        subject_properties.extend(
            {"name": f"{prefix}{name}", "value": value}
            for name, value in _finding_properties(finding)
        )
        subject_properties.extend(
            {"name": f"{prefix}evidence_id", "value": evidence_keys.get(evidence_id, evidence_id)}
            for evidence_id in finding.evidence_ids
        )
        subject_properties.extend(
            {"name": f"{prefix}failure_category", "value": category}
            for category in _finding_failure_categories(result, finding)
        )
    return annotations, verdicts


def _finding_properties(finding: Finding) -> tuple[tuple[str, str], ...]:
    return (
        ("readiness", finding.readiness.value),
        ("severity", finding.severity.value),
        ("rule_id", finding.rule_id),
        ("finding_type", finding.finding_type),
        ("confidence", finding.confidence.value),
        ("runtime", finding.runtime or "unknown"),
    )


def _finding_annotation(
    result: ScanResult,
    finding: Finding,
    subject: str,
    finding_key: str,
    evidence_keys: dict[str, str],
    timestamp: str,
) -> dict[str, Any]:
    """Serialize one finding as a subject-linked CycloneDX annotation."""
    failure_categories = _finding_failure_categories(result, finding)
    failure_text = (
        f"\nFailure category: {', '.join(failure_categories)}" if failure_categories else ""
    )
    cwe_text = f"\nCWE: {', '.join(finding.cwe_ids)}" if finding.cwe_ids else ""
    return {
        "bom-ref": f"annotation/finding/{finding_key}",
        "subjects": [subject],
        "annotator": {
            "component": {"bom-ref": "tool/qureddy", "name": "qureddy", "type": "application"}
        },
        "timestamp": timestamp,
        "text": (
            f"{finding.title}\n{finding.description}"
            f"\nFinding reference: {finding_key}"
            f"\nFinding hash: {finding_hash(result.target, finding)}"
            f"\nRule ID: {finding.rule_id}"
            f"\nFinding type: {finding.finding_type}"
            f"\nReadiness: {finding.readiness.value}"
            f"\nSeverity: {finding.severity.value}"
            f"\nRuntime: {finding.runtime or 'unknown'}"
            f"\nEvidence IDs: {', '.join(evidence_keys.get(item, item) for item in finding.evidence_ids)}"
            f"\nConfidence: {finding.confidence.value}"
            f"{failure_text}{cwe_text}"
        ),
    }


def _finding_failure_categories(result: ScanResult, finding: Finding) -> tuple[str, ...]:
    """Return failure categories explicitly carried by the finding's evidence."""
    evidence_by_id = {evidence.id: evidence for evidence in result.evidence}
    return tuple(
        sorted(
            {
                evidence.failure_category.value
                for evidence_id in finding.evidence_ids
                if (evidence := evidence_by_id.get(evidence_id)) is not None
                and evidence.failure_category is not None
            }
        )
    )


def _certificate_refs(result: ScanResult) -> dict[str, str]:
    """Index certificate components by the observation that supplied them."""
    return {
        item.id: certificate_component_ref(item.certificate_record)
        for item in result.evidence
        if item.certificate_record is not None
    }


def _finding_subject_ref(finding: Finding, certificate_refs: dict[str, str]) -> str:
    """Choose the emitted asset that owns one finding's fact."""
    if finding.finding_type == FINDING_TYPE_INVALID_ML_DSA_KEY_USAGE:
        return certificate_refs.get(finding.evidence_ids[0], ENDPOINT_REF)
    if (
        finding.rule_id
        in {
            "tls.legacy.protocol_offered",
            "tls.classical.protocol_offered",
        }
        and finding.protocol_version
    ):
        return protocol_ref(finding.protocol, finding.protocol_version)
    subject_name = finding.negotiated_group or finding.algorithm
    if subject_name:
        parts = decompose_cipher_suite(subject_name)
        if finding.rule_id in {"tls.transport.weak", "tls.legacy.cipher_weak"} and parts:
            subject_name = parts.cipher
        return algorithm_ref(subject_name)
    if finding.protocol_version:
        return protocol_ref(finding.protocol, finding.protocol_version)
    return ENDPOINT_REF


def _stable_evidence_keys(result: ScanResult) -> dict[str, str]:
    """Map run-local evidence IDs to stable references inside this CBOM."""
    return {evidence.id: f"evidence/{index:04d}" for index, evidence in enumerate(result.evidence)}
