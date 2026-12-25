# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""OCSF v1.6.0 Vulnerability Finding output format renderer.

Produces Open Cybersecurity Schema Framework events for SIEM and security
data lake integration.
"""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING, Any

from qureddy.output._finding_common import (
    CONFIDENCE_TO_OCSF,
    SEVERITY_TO_OCSF,
    finding_meta,
)

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

# OCSF constants
CLASS_UID = 2002  # Vulnerability Finding
CATEGORY_UID = 2  # Findings
ACTIVITY_ID = 1  # Create
TYPE_UID = 200201  # Vulnerability Finding: Create
STATUS_ID = 1  # Success
OCSF_VERSION = "1.6.0"
TOOL_URL = "https://breachsafe.io/qureddy"


def _ocsf_metadata(result: ScanResult) -> dict[str, Any]:
    """Build OCSF metadata block."""
    return {
        "version": OCSF_VERSION,
        "product": {
            "name": "QuReddy",
            "version": result.scan.scanner_version,
            "vendor_name": "BreachSAFE",
            "url_string": TOOL_URL,
        },
        "logged_time": result.scan.completed_at.isoformat().replace("+00:00", "Z"),
    }


def _ocsf_finding_info(finding: Finding) -> dict[str, Any]:
    """Build OCSF finding_info block."""
    info: dict[str, Any] = {
        "uid": finding.id,
        "title": finding.title,
        "desc": finding.description,
        "types": [finding.rule_id],
    }
    if finding.references:
        info["src_url"] = finding.references[0]
    return info


def _ocsf_vulnerability(finding: Finding) -> dict[str, Any]:
    """Build OCSF vulnerability entry."""
    vuln: dict[str, Any] = {
        "title": finding.title,
        "desc": finding.description,
        "severity": finding.severity.value,
    }

    # CWE
    if finding.cwe_ids:
        cwe_id = finding.cwe_ids[0]
        # Strip "CWE-" prefix if present for numeric uid
        numeric_id = cwe_id.lstrip("CWE-") if cwe_id.startswith("CWE-") else cwe_id
        vuln["cwe"] = {"uid": int(numeric_id), "caption": cwe_id}

    # References
    if finding.references:
        vuln["references"] = list(finding.references)

    # Remediation
    if finding.remediation:
        vuln["remediation"] = {"desc": finding.remediation}

    # CVSS
    if finding.cvss_score is not None:
        vuln["cvss"] = {"score": finding.cvss_score}
        if finding.cvss_metrics:
            vuln["cvss"]["metrics"] = finding.cvss_metrics

    return vuln


def _ocsf_observables(result: ScanResult, finding: Finding) -> list[dict[str, Any]]:
    """Build OCSF observables."""
    target = result.target
    observables: list[dict[str, Any]] = []

    # Hostname
    observables.append({"type_id": 2, "type": "Hostname", "value": target.host})

    # Port
    if target.port is not None:
        observables.append({"type_id": 10, "type": "Port", "value": str(target.port)})

    # Protocol
    observables.append(
        {"type_id": 99, "type": "Other", "name": "protocol", "value": finding.protocol}
    )

    # Subject (for wallet scans)
    if target.subject:
        observables.append(
            {"type_id": 99, "type": "Other", "name": "subject", "value": target.subject}
        )

    return observables


def _ocsf_resources(result: ScanResult) -> list[dict[str, Any]]:
    """Build OCSF resources."""
    target = result.target
    endpoint = target.host if target.port is None else f"{target.host}:{target.port}"
    return [{"type": "Network Endpoint", "name": endpoint, "uid": target.locator}]


def _ocsf_enrichments(result: ScanResult, finding: Finding) -> list[dict[str, Any]]:
    """Build OCSF enrichments from finding metadata."""
    meta = finding_meta(result, finding)
    enrichments: list[dict[str, Any]] = []

    # Map metadata to enrichment types
    type_map = {
        "readiness": "quantum_assessment",
        "quscore": "risk_score",
        "quscore_rating": "risk_rating",
        "algorithm": "crypto_primitive",
        "primitive": "crypto_primitive",
        "protocol_version": "crypto_primitive",
        "negotiated_group": "crypto_primitive",
        "key_size": "crypto_primitive",
        "ike_exchange_mode": "protocol_detail",
        "transport": "protocol_detail",
        "probe_state": "protocol_detail",
    }

    for key, value in meta.items():
        if key in ("finding_id", "finding_hash", "asset_id", "evidence_ids", "scan_id"):
            continue  # Skip identity fields, they're in finding_info
        enrichment_type = type_map.get(key, "metadata")
        enrichments.append({
            "name": key,
            "type": enrichment_type,
            "value": str(value) if not isinstance(value, str) else value,
        })

    return enrichments


def _ocsf_event(result: ScanResult, finding: Finding) -> dict[str, Any]:
    """Build complete OCSF Vulnerability Finding event."""
    return {
        "activity_id": ACTIVITY_ID,
        "category_uid": CATEGORY_UID,
        "class_uid": CLASS_UID,
        "type_uid": TYPE_UID,
        "severity_id": SEVERITY_TO_OCSF[finding.severity],
        "time": result.scan.completed_at.isoformat().replace("+00:00", "Z"),
        "metadata": _ocsf_metadata(result),
        "finding_info": _ocsf_finding_info(finding),
        "vulnerabilities": [_ocsf_vulnerability(finding)],
        "observables": _ocsf_observables(result, finding),
        "resources": _ocsf_resources(result),
        "enrichments": _ocsf_enrichments(result, finding),
        "confidence_id": CONFIDENCE_TO_OCSF[finding.confidence],
        "status_id": STATUS_ID,
        "message": finding.description,
    }


def render_ocsf(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render ScanResult as OCSF v1.6.0 JSONL (one event per finding)."""
    target = stream if stream is not None else sys.stdout

    # Sort by finding_hash for determinism
    for finding in sorted(
        result.findings,
        key=lambda f: finding_meta(result, f).get("finding_hash", ""),
    ):
        event = _ocsf_event(result, finding)
        json.dump(event, target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")
