# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical finding → emitted subject → annotation and verdict properties."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.core.vocabulary import ObservationType
from qureddy.output.cbom_assets import ENDPOINT_REF, algorithm_ref, protocol_ref
from qureddy.output.cbom_cipher import decompose_cipher_suite
from qureddy.output.cbom_components import certificate_component_ref
from qureddy.scanners.common.finding_types import (
    FINDING_TYPE_EXPIRED_CERTIFICATE,
    FINDING_TYPE_WEAK_CERTIFICATE_SIGNATURE,
)

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


# CycloneDX requires annotation.timestamp; reproducible mode pins it to the
# Unix epoch so identical scans produce byte-identical output (#162).
_REPRODUCIBLE_TIMESTAMP = "1970-01-01T00:00:00+00:00"


def emitted_subject_ref(ref: str, component_refs: set[str]) -> str:
    """Keep observations of absent assets on the endpoint without inventing components."""
    return ref if ref in component_refs else ENDPOINT_REF


def finding_annotations(
    result: ScanResult, component_refs: set[str], *, reproducible: bool
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, str]]]]:
    """Build native finding annotations and finding-scoped properties (#1243)."""
    timestamp = _REPRODUCIBLE_TIMESTAMP if reproducible else result.scan.completed_at.isoformat()
    annotations: list[dict[str, Any]] = []
    verdicts: dict[str, list[dict[str, str]]] = {}
    finding_keys: dict[str, int] = {}
    evidence_keys = _stable_evidence_keys(result)
    certificate_refs = {
        row.id: certificate_component_ref(cert)
        for row in result.evidence
        if result.target.scheme in {"cert", "tls"}
        and row.observation_type is ObservationType.OBSERVED
        and (cert := row.certificate_record) is not None
    }
    failures = {e.id: e.failure_category.value for e in result.evidence if e.failure_category}
    for finding in result.findings:
        candidate = _finding_subject_ref(finding, certificate_refs)
        subject = emitted_subject_ref(candidate, component_refs)
        base_key = finding_hash(result.target, finding)
        finding_key = _unique_key(base_key, finding_keys)
        evidence_ids = tuple(evidence_keys.get(ref, ref) for ref in finding.evidence_ids)
        categories = _finding_failure_categories(failures, finding)
        annotations.append(
            _finding_annotation(
                finding, subject, base_key, finding_key, evidence_ids, categories, timestamp
            )
        )
        subject_properties = verdicts.setdefault(subject, [])
        prefix = f"qureddy:finding.{finding_key}."
        subject_properties.extend(
            {"name": f"{prefix}{name}", "value": value}
            for name, value in _finding_properties(result, finding)
        )
        subject_properties.extend(
            {"name": f"{prefix}evidence_id", "value": evidence_id} for evidence_id in evidence_ids
        )
        subject_properties.extend(
            {"name": f"{prefix}failure_category", "value": category} for category in categories
        )
    return annotations, verdicts


def _unique_key(base_key: str, counts: dict[str, int]) -> str:
    """Preserve each finding hash while disambiguating its annotation references."""
    number = counts.get(base_key, 0)
    counts[base_key] = number + 1
    return f"{base_key}-{number:02d}" if number else base_key


def _finding_properties(result: ScanResult, finding: Finding) -> tuple[tuple[str, str], ...]:
    fields: tuple[tuple[str, str], ...] = (
        ("readiness", finding.readiness.value),
        ("severity", finding.severity.value),
        ("rule_id", finding.rule_id),
        ("finding_type", finding.finding_type),
        ("confidence", finding.confidence.value),
        ("runtime", finding.runtime or "unknown"),
    )
    if finding.dkim is not None:
        fields += (("dkim.policy", finding.dkim.policy), ("dkim.verdict", finding.dkim.verdict))
    if result.target.scheme == "email":
        # A shared signature algorithm is never the subject of a delivery's grade.
        fields += (("asset_id", finding.asset_id),)
        fields += tuple(
            (name, str(value)) for name, value in result.quscore_metadata_for(finding).items()
        )
    return fields


def _finding_annotation(
    finding: Finding,
    subject: str,
    base_key: str,
    finding_key: str,
    evidence_ids: tuple[str, ...],
    failure_categories: tuple[str, ...],
    timestamp: str,
) -> dict[str, Any]:
    """Serialize one finding as a subject-linked CycloneDX annotation."""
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
            f"\nFinding hash: {base_key}"
            f"\nRule ID: {finding.rule_id}"
            f"\nFinding type: {finding.finding_type}"
            f"\nReadiness: {finding.readiness.value}"
            f"\nSeverity: {finding.severity.value}"
            f"\nRuntime: {finding.runtime or 'unknown'}"
            f"\nEvidence IDs: {', '.join(evidence_ids)}"
            f"\nConfidence: {finding.confidence.value}"
            f"{failure_text}{cwe_text}"
        ),
    }


def _finding_failure_categories(failures: dict[str, str], finding: Finding) -> tuple[str, ...]:
    """Return only failures carried by evidence linked to this finding."""
    return tuple(sorted({failures[ref] for ref in finding.evidence_ids if ref in failures}))


def _finding_subject_ref(finding: Finding, certificate_refs: dict[str, str]) -> str:
    """Choose the emitted asset that owns one finding's fact."""
    # Multiple PEM blocks or chain positions may share an algorithm. Keep
    # the annotation and its verdict on the certificate the finding cites.
    if (
        finding.finding_type
        in {
            FINDING_TYPE_EXPIRED_CERTIFICATE,
            FINDING_TYPE_WEAK_CERTIFICATE_SIGNATURE,
            "cert.key_usage.incompatible",
        }
        and len(finding.evidence_ids) == 1
        and (ref := certificate_refs.get(finding.evidence_ids[0])) is not None
    ):
        return ref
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
