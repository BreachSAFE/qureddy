# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""OCSF v1.6.0 Detection and Vulnerability Finding events.

Finding → event severity
Finding UID → stable hash, provenance, optional CVSS and DKIM, ordered evidence references
Report assessment → resource enrichment with the canonical scale and direction
"""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING, Any

from qureddy.core.cwe import cwe_info_for_id
from qureddy.core.finding_identity import finding_hash
from qureddy.core.target_models import EmailDomainTarget, is_file_target, is_ip_literal
from qureddy.output._finding_common import (
    SEVERITY_TO_OCSF,
    finding_meta,
)
from qureddy.output.index import build_index

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Finding, ScanResult
    from qureddy.output.index import RenderIndex

# OCSF constants
_VULNERABILITY = 2002
_DETECTION = 2004
CATEGORY_UID = 2  # Findings
ACTIVITY_ID = 1  # Create
STATUS_ID = 1  # New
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
        "logged_time": int(result.scan.completed_at.timestamp() * 1000),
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


def _ocsf_vulnerability(finding: Finding, cwe_id: str) -> dict[str, Any]:
    """OCSF 1.6 vulnerability.cwe is singular. Keep the full identifier on each entry."""
    cwe = {"uid": cwe_id}
    if info := cwe_info_for_id(cwe_id):
        cwe["caption"] = info.name
    vuln: dict[str, Any] = {
        "title": finding.title,
        "desc": finding.description,
        "severity": finding.severity.value,
        "cwe": cwe,
    }
    if finding.references:
        vuln["references"] = list(finding.references)
    if finding.remediation:
        vuln["remediation"] = {"desc": finding.remediation}
    # OCSF 1.6 cvss is an array of CVSS objects with version, base_score, vector_string
    if finding.cvss_score is not None:
        cvss_entry: dict[str, Any] = {
            "version": "3.1",
            "base_score": finding.cvss_score,
        }
        if finding.cvss_metrics:
            cvss_entry["vector_string"] = finding.cvss_metrics
        vuln["cvss"] = [cvss_entry]
    return vuln


def _ocsf_observables(result: ScanResult, finding: Finding) -> list[dict[str, Any]]:
    """Build OCSF observables."""
    target = result.target
    observables: list[dict[str, Any]] = []

    # OCSF 1.6 Observable.type_id distinguishes DNS names from IP literals and resource IDs.
    if is_file_target(target):
        observables.append({"type_id": 10, "type": "Resource UID", "value": target.locator})
    elif is_ip_literal(target.host):
        observables.append({"type_id": 2, "type": "IP Address", "value": target.host})
    else:
        observables.append({"type_id": 1, "type": "Hostname", "value": target.host})
    if target.port is not None:
        observables.append({"type_id": 11, "type": "Port", "value": str(target.port)})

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


def _target_resource(result: ScanResult) -> dict[str, Any]:
    """The report target remains available even for findings on a child resource."""
    target = result.target
    if isinstance(target, EmailDomainTarget) and target.is_message:
        return {"type": "Email Message", "uid": target.locator}
    if target.port is None:
        return {"type": "Domain", "name": target.host, "uid": target.locator}
    return {
        "type": "Network Endpoint",
        "name": f"{target.host}:{target.port}",
        "uid": target.locator,
    }


def _ocsf_resources(result: ScanResult, asset: Asset) -> list[dict[str, Any]]:
    """The finding's subject is always first, followed by its parent when distinct."""
    kind = "Email Delivery" if asset.asset_type == "email.delivery" else asset.asset_type
    subject = {"type": kind, "uid": asset.locator, "name": asset.display_name}
    if result.target.scheme == "cert":
        return [subject]
    parent = _target_resource(result)
    return [parent] if asset.locator == parent["uid"] else [subject, parent]


# A CVSS vector can be available independently of its score. Neither implies a CVE.
# DKIM belongs to the individual finding because a delivery can have several signatures.
_FINDING_FIELDS = frozenset(
    {
        "finding_hash",
        "asset_id",
        "evidence_ids",
        "certificate_pem_by_evidence",
        "scan_id",
        "cvss_score",
        "cvss_metrics",
        "dkim",
    }
)

_ENRICHMENT_TYPES = {
    "readiness": "quantum_assessment",
    "algorithm": "crypto_primitive",
    "primitive": "crypto_primitive",
    "protocol_version": "crypto_primitive",
    "negotiated_group": "crypto_primitive",
    "key_size": "crypto_primitive",
    "ike_exchange_mode": "protocol_detail",
    "transport": "protocol_detail",
    "probe_state": "protocol_detail",
}


def _ocsf_enrichments(
    index: RenderIndex, finding: Finding, resource_uid: str
) -> list[dict[str, Any]]:
    """OCSF v1.6 enrichment data is JSON. Preserve numeric grades on the assessed resource."""
    enrichments: list[dict[str, Any]] = []
    assessment = {}
    links = finding.model_dump(mode="json", include={"cwe_ids", "references"})
    for key, value in finding_meta(index, finding).items():
        if key.startswith("quscore"):
            assessment[key] = value
        elif key in _FINDING_FIELDS:
            links[key] = value
        elif key != "finding_id":
            enrichments.append(
                {
                    "name": key,
                    "type": _ENRICHMENT_TYPES.get(key, "metadata"),
                    "value": str(value),
                    "data": {key: value},
                }
            )
    if assessment:
        enrichments.append(
            {
                "name": "resources[0].uid",
                "value": resource_uid,
                "type": "qureddy_assessment",
                "data": assessment,
            }
        )
    enrichments.append(
        {"name": "finding_info.uid", "value": finding.id, "type": "metadata", "data": links}
    )
    return enrichments


def _ocsf_event(index: RenderIndex, finding: Finding) -> dict[str, Any]:
    """Derive the type UID from the class and activity before attaching scoped evidence."""
    result = index.result
    resources = _ocsf_resources(result, index.assets[finding.asset_id])
    metadata = _ocsf_metadata(result)
    # In OCSF 1.6, a vulnerability requires one of advisory, CVE or CWE.
    # QuReddy publishes CWE identities only. A port cannot establish one.
    class_uid = _VULNERABILITY if finding.cwe_ids else _DETECTION
    event: dict[str, Any] = {
        "activity_id": ACTIVITY_ID,
        "category_uid": CATEGORY_UID,
        "class_uid": class_uid,
        "type_uid": class_uid * 100 + ACTIVITY_ID,
        "severity_id": SEVERITY_TO_OCSF[finding.severity],
        "time": metadata["logged_time"],
        "metadata": metadata,
        "finding_info": _ocsf_finding_info(finding),
        "observables": _ocsf_observables(result, finding),
        "resources": resources,
        "enrichments": _ocsf_enrichments(index, finding, resources[0]["uid"]),
        "status_id": STATUS_ID,
        "message": finding.description,
    }
    if finding.cwe_ids:
        event["vulnerabilities"] = [
            _ocsf_vulnerability(finding, cwe_id) for cwe_id in finding.cwe_ids
        ]
    elif finding.remediation:
        event["remediation"] = {"desc": finding.remediation}
    return event


def render_ocsf(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render ScanResult as OCSF v1.6.0 JSONL (one event per finding)."""
    target = stream if stream is not None else sys.stdout

    index = build_index(result)
    # Sort by finding_hash for determinism
    for finding in sorted(
        result.findings,
        key=lambda f: finding_hash(result.target, f),
    ):
        event = _ocsf_event(index, finding)
        json.dump(event, target, ensure_ascii=True, separators=(",", ":"))
        target.write("\n")
