# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""OCSF 1.10 Vulnerability Finding output adapter for SIEM streaming."""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING, Iterator

from qureddy import __version__
from qureddy.core.vocabulary import Severity

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult

# OCSF severity_id mapping (1=info to 5=critical)
_OCSF_SEVERITY = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def render_ocsf(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render a ScanResult as OCSF 1.10 JSONL (one event per finding).

    Uses Vulnerability Finding class (uid=2002) per OCSF specification.
    Output is JSONL format - one JSON object per line for streaming to SIEMs.
    """
    target_stream = stream if stream is not None else sys.stdout
    for event in _generate_ocsf_events(result):
        json.dump(event, target_stream, separators=(",", ":"), ensure_ascii=True)
        target_stream.write("\n")


def _generate_ocsf_events(result: ScanResult) -> Iterator[dict]:
    """Generate one OCSF event per finding."""
    base_time = result.scan.completed_at.isoformat()
    resources = _build_resources(result)
    metadata = _build_metadata()

    for finding in result.findings:
        yield _finding_to_event(finding, result, base_time, resources, metadata)


def _finding_to_event(
    finding: Finding,
    result: ScanResult,
    time: str,
    resources: list[dict],
    metadata: dict,
) -> dict:
    """Convert one Finding to an OCSF Vulnerability Finding event."""
    event: dict = {
        # OCSF class identification
        "class_uid": 2002,
        "class_name": "Vulnerability Finding",
        "category_uid": 2,
        "category_name": "Findings",
        # Activity: Create (1)
        "activity_id": 1,
        "activity_name": "Create",
        # Severity
        "severity_id": _OCSF_SEVERITY[finding.severity],
        "severity": finding.severity.value.capitalize(),
        # Time
        "time": time,
        # Status: New (1)
        "status_id": 1,
        "status": "New",
        # Type: vulnerability scan finding
        "type_uid": 200201,
        "type_name": "Vulnerability Finding: Create",
        # Resources (v1.3.0+ uses array, not deprecated single resource)
        "resources": resources,
        # Finding info
        "finding_info": _build_finding_info(finding),
        # Vulnerabilities array
        "vulnerabilities": [_build_vulnerability(finding)],
        # Scanner metadata
        "metadata": metadata,
    }

    # Add observables for evidence
    observables = _build_observables(finding, result)
    if observables:
        event["observables"] = observables

    return event


def _build_finding_info(finding: Finding) -> dict:
    """Build the OCSF finding_info object."""
    info: dict = {
        "uid": finding.id,
        "title": finding.title,
        "desc": finding.description,
        "types": [finding.rule_id],
    }
    # Add first CWE if present
    if finding.cwe_ids:
        info["cwe"] = {"uid": finding.cwe_ids[0]}
    # Add quantum-specific data as extension
    data: dict = {}
    if finding.algorithm:
        data["algorithm"] = finding.algorithm
    if finding.nist_quantum_security_level is not None:
        data["nist_quantum_security_level"] = finding.nist_quantum_security_level
    if finding.classical_security_level is not None:
        data["classical_security_level"] = finding.classical_security_level
    if finding.readiness:
        data["quantum_readiness"] = finding.readiness.value
    if data:
        info["data"] = data
    return info


def _build_vulnerability(finding: Finding) -> dict:
    """Build an OCSF vulnerability object."""
    vuln: dict = {
        "uid": finding.rule_id,
        "title": finding.title,
        "desc": finding.description,
        "severity": finding.severity.value.capitalize(),
    }
    if finding.cwe_ids:
        vuln["cwe"] = {"uid": finding.cwe_ids[0]}
    if finding.references:
        vuln["references"] = list(finding.references)
    return vuln


def _build_resources(result: ScanResult) -> list[dict]:
    """Build the OCSF resources array from assets."""
    resources = []
    for asset in result.assets:
        resource: dict = {
            "uid": asset.id,
            "name": asset.display_name,
            "type": asset.asset_type,
        }
        # Add endpoint details
        if asset.locator:
            resource["data"] = {"locator": asset.locator}
        resources.append(resource)
    # Include target as resource if no assets
    if not resources:
        resources.append(
            {
                "uid": result.target.locator,
                "name": result.target.locator,
                "type": "endpoint",
            }
        )
    return resources


def _build_observables(finding: Finding, result: ScanResult) -> list[dict]:
    """Build observables from evidence items linked to the finding."""
    observables = []
    for evidence_id in finding.evidence_ids:
        evidence = _find_evidence(evidence_id, result.evidence)
        if evidence:
            obs: dict = {
                "name": evidence.evidence_type,
                "type_id": 99,  # Other
                "type": "Other",
                "value": evidence.id,
            }
            if evidence.algorithm:
                obs["data"] = {"algorithm": evidence.algorithm}
            observables.append(obs)
    return observables


def _build_metadata() -> dict:
    """Build OCSF metadata with scanner product info."""
    return {
        "version": "1.10.0",
        "product": {
            "name": "qureddy",
            "vendor_name": "BreachSAFE",
            "version": __version__,
        },
    }


def _find_evidence(evidence_id: str, evidence: tuple[Evidence, ...]) -> Evidence | None:
    """Find evidence by ID."""
    for item in evidence:
        if item.id == evidence_id:
            return item
    return None
