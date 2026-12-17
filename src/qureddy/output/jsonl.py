# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Osmedeus/nuclei-compatible JSONL output adapter.

ScanResult.findings ──▶ Nuclei-shaped finding record ──▶ stdout JSONL
                              ├─▶ info.classification.cwe-id
                              └─▶ info.metadata.cwe_ids
ScanResult.summary  ────────────────────────────────────▶ trailing summary record
"""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.output._nuclei_common import _ip_or_none, _nuclei_type

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


def _finding_metadata(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Project QuReddy-specific finding metadata for the JSONL contract."""
    return {
        "finding_id": finding.id,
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
        "classification_status": (
            finding.classification_status.value if finding.classification_status else None
        ),
        "key_size": finding.key_size,
        "parameter_set_identifier": finding.parameter_set_identifier,
        "oid": finding.oid,
        "protocol_identifiers": [
            identifier.model_dump(mode="json") for identifier in finding.protocol_identifiers
        ],
        "ike_exchange_mode": (
            finding.ike_exchange_mode.value if finding.ike_exchange_mode is not None else None
        ),
        "ike_exchange_modes": [mode.value for mode in finding.ike_exchange_modes],
        "transport": finding.transport.value if finding.transport is not None else None,
        "probe_state": finding.probe_state.value if finding.probe_state is not None else None,
        "attempt_number": finding.attempt_number,
        "return_code": finding.return_code,
        "duration_ms": finding.duration_ms,
        "probe_identity": finding.probe_identity,
        "bom_ref": finding.bom_ref,
        "cwe_ids": list(finding.cwe_ids),
        "scan_id": result.scan.scan_id,
        "scanner_version": result.scan.scanner_version,
    }


def _omit_none(d: dict[str, Any]) -> dict[str, Any]:
    """Remove keys with None values for strict Nuclei compatibility (#1310)."""
    return {k: v for k, v in d.items() if v is not None}


def _finding_classification(finding: Finding) -> dict[str, Any]:
    return _omit_none(
        {
            "oid": finding.oid,
            "nist-quantum-security-level": finding.nist_quantum_security_level,
            "cwe-id": list(finding.cwe_ids) if finding.cwe_ids else None,
            "cvss-metrics": finding.cvss_metrics,
            "cvss-score": finding.cvss_score,
        }
    )


def finding_record(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Project one domain finding into the line-oriented wire contract.

    Issue #1310: Nuclei ResultEvent contract (pkg.go.dev/github.com/projectdiscovery/nuclei/v3/pkg/output):
    - port is string, not int
    - optional fields should be omitted, not null
    - url is the base URL (scheme://host:port), not the wallet account
    """
    extracted = [
        value
        for value in (
            finding.algorithm,
            finding.protocol_version,
            finding.negotiated_group,
        )
        if value is not None
    ]
    # Issue #1024: wallet scans identify by subject (account), not indexer endpoint.
    identity = result.target.subject or f"{result.target.host}:{result.target.port}"
    # Issue #1310: url is base URL; wallet account goes in host/matched-at.
    base_url = result.target.locator
    record: dict[str, Any] = {
        "template-id": finding.rule_id,
        "type": _nuclei_type(result.target.scheme),
        "host": identity,
        "matched-at": identity,
        "url": base_url,
        "port": str(result.target.port),  # Issue #1310: Nuclei expects string.
        "timestamp": result.scan.completed_at.isoformat(),
        "matcher-status": True,
        "extracted-results": extracted,
        "finding_hash": finding.finding_hash or finding_hash(result.target, finding),
        "info": {
            "name": finding.title,
            "severity": finding.severity.value,
            "description": finding.description,
            "tags": ["pqc", result.scan.scanner_name, finding.finding_type],
            "classification": _finding_classification(finding),
            "metadata": _finding_metadata(result, finding),
        },
    }
    # Issue #1310: omit optional fields instead of emitting null.
    ip = _ip_or_none(result.target.host)
    if ip is not None:
        record["ip"] = ip
    matcher_name = next(iter(extracted), None)
    if matcher_name is not None:
        record["matcher-name"] = matcher_name
    if finding.references:
        record["info"]["reference"] = list(finding.references)
    if finding.remediation:
        record["info"]["remediation"] = finding.remediation
    return record


def _interpretation_record(result: ScanResult) -> dict[str, Any] | None:
    """Build the interpretation sub-record if all required fields are present."""
    interpretation = result.summary.interpretation
    if interpretation is None:
        return None
    display = interpretation.display
    if display is None:  # pragma: no cover
        return None
    evaluation = display.evaluation
    if evaluation is None:  # pragma: no cover
        return None
    return {
        "overall_status": display.overall_status,
        "quantum_protection": display.quantum_protection,
        "future_quantum_risk": display.future_quantum_risk,
        "current_hygiene": display.current_hygiene,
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


def _ike_probe_records(result: ScanResult) -> list[dict[str, Any]]:
    """Preserve typed IKE probe rows in the line-oriented scan summary."""
    return [
        {
            "ike_exchange_mode": evidence.ike_exchange_mode.value,
            "transport": evidence.transport.value if evidence.transport is not None else None,
            "probe_state": evidence.probe_state.value if evidence.probe_state is not None else None,
            "failure_category": (
                evidence.failure_category.value if evidence.failure_category is not None else None
            ),
            "attempt_number": evidence.attempt_number,
            "return_code": evidence.return_code,
            "duration_ms": evidence.duration_ms,
            "probe_identity": evidence.probe_identity,
        }
        for evidence in result.evidence
        if evidence.protocol == "ike" and evidence.ike_exchange_mode is not None
    ]


def _coverage_records(result: ScanResult) -> list[dict[str, Any]]:
    """Project canonical collector coverage into the JSONL scan summary."""
    return [
        {
            "collector": receipt.collector,
            "runtime": receipt.runtime,
            "scope": receipt.scope,
            "state": receipt.state.value,
            "reason": receipt.reason,
        }
        for receipt in result.coverage
    ]


def summary_record(result: ScanResult) -> dict[str, Any]:
    """Project the canonical CISO interpretation into the final JSONL record."""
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
        "coverage": _coverage_records(result),
        "interpretation": _interpretation_record(result),
    }
    if result.target.scheme == "ike":
        record["ike_probes"] = _ike_probe_records(result)
        record["ike_dependency_status"] = [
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
    return record


def render_jsonl(
    result: ScanResult, stream: IO[str] | None = None, *, include_summary: bool = True
) -> None:
    """Emit one compact, deterministic JSON object per finding.

    The documented ``jsonl`` projection includes a trailing canonical summary.
    Strict Nuclei consumers use ``--format nuclei`` and the typed Nuclei adapter,
    which never emits a summary record (#1311).
    """
    target = stream if stream is not None else sys.stdout
    records = [finding_record(result, finding) for finding in result.findings]
    for record in sorted(records, key=lambda r: r.get("finding_hash", "")):
        json.dump(record, target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")
    if include_summary:
        json.dump(summary_record(result), target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")
