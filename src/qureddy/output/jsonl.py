# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Osmedeus/nuclei-compatible JSONL output adapter.

ScanResult.findings ──▶ Nuclei-shaped finding record ──▶ stdout JSONL
                              ├─▶ info.classification.cwe-id
                              └─▶ info.metadata.cwe_ids
ScanResult.summary  ────────────────────────────────────▶ trailing summary record
"""

from __future__ import annotations

import ipaddress
import json
import operator
import sys
from typing import IO, TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.core.models import Severity

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


#: CVSS 3.1 base scores derived from severity for Nuclei compatibility.
#: These are conservative estimates based on typical vulnerability scoring.
_SEVERITY_CVSS: dict[Severity, tuple[float, str]] = {
    Severity.CRITICAL: (9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    Severity.HIGH: (8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    Severity.MEDIUM: (5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    Severity.LOW: (3.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    Severity.INFO: (0.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


def _ip_or_none(host: str) -> str | None:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


#: Scheme to nuclei template type. A scheme absent here falls back to itself,
#: so a new scanner writes JSONL instead of raising KeyError at render time.
_NUCLEI_TYPES: dict[str, str] = {
    "tls": "ssl",
    "ssh": "ssh",
    "ike": "ike",
    "btc": "wallet",
    "eth": "wallet",
}


def _nuclei_type(scheme: str) -> str:
    return _NUCLEI_TYPES.get(scheme, scheme)


def _finding_metadata(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Project QuReddy-specific finding metadata for the JSONL contract."""
    return {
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
        "key_size": finding.key_size,
        "parameter_set_identifier": finding.parameter_set_identifier,
        "oid": finding.oid,
        "bom_ref": finding.bom_ref,
        "cwe_ids": list(finding.cwe_ids),
        "scan_id": result.scan.scan_id,
        "scanner_version": result.scan.scanner_version,
    }


def finding_record(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Project one domain finding into the line-oriented wire contract."""
    extracted = [
        value
        for value in (
            finding.algorithm,
            finding.protocol_version,
            finding.negotiated_group,
        )
        if value is not None
    ]
    cvss_score, cvss_metrics = _SEVERITY_CVSS.get(finding.severity, (0.0, ""))
    return {
        "template-id": finding.rule_id,
        "type": _nuclei_type(result.target.scheme),
        "host": f"{result.target.host}:{result.target.port}",
        "matched-at": f"{result.target.host}:{result.target.port}",
        "url": result.target.locator,
        "port": result.target.port,
        "ip": _ip_or_none(result.target.host),
        "timestamp": result.scan.completed_at.isoformat(),
        "matcher-name": next(iter(extracted), None),
        "matcher-status": True,
        "extracted-results": extracted,
        "finding_hash": finding_hash(result.target, finding),
        "info": {
            "name": finding.title,
            "severity": finding.severity.value,
            "description": finding.description,
            "tags": ["pqc", result.scan.scanner_name, finding.finding_type],
            "reference": list(finding.references) if finding.references else None,
            "remediation": finding.remediation,
            "classification": {
                "oid": finding.oid,
                "nist-quantum-security-level": finding.nist_quantum_security_level,
                "cwe-id": list(finding.cwe_ids),
                "cvss-metrics": cvss_metrics,
                "cvss-score": cvss_score,
            },
            "metadata": _finding_metadata(result, finding),
        },
    }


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


def summary_record(result: ScanResult) -> dict[str, Any]:
    """Project the canonical CISO interpretation into the final JSONL record."""
    highest_severity = result.summary.highest_severity
    failure_category = result.summary.failure_category
    return {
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
        "interpretation": _interpretation_record(result),
    }


def render_jsonl(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Emit one compact, deterministic JSON object per finding."""
    target = stream if stream is not None else sys.stdout
    records = [finding_record(result, finding) for finding in result.findings]
    for record in sorted(records, key=operator.itemgetter("finding_hash")):
        json.dump(record, target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")
    json.dump(summary_record(result), target, ensure_ascii=True, separators=(",", ":"))
    target.write("\n")
