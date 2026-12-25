# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SARIF 2.1.0 output format renderer.

Produces Static Analysis Results Interchange Format for GitHub Security tab,
DefectDojo, and other SARIF consumers.
"""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING, Any

from qureddy.output._finding_common import SEVERITY_TO_SARIF, finding_meta
from qureddy.output._nuclei_common import _ip_or_none

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://breachsafe.io/qureddy"


def _sarif_location(result: ScanResult) -> dict[str, Any]:
    """Build SARIF location from target."""
    target = result.target
    endpoint = target.host if target.port is None else f"{target.host}:{target.port}"
    location: dict[str, Any] = {
        "physicalLocation": {"artifactLocation": {"uri": target.locator}},
        "logicalLocations": [
            {
                "name": target.host,
                "kind": "endpoint",
                "fullyQualifiedName": endpoint,
            }
        ],
    }
    return location


def _sarif_taxa(cwe_ids: tuple[str, ...]) -> list[dict[str, Any]]:
    """Build SARIF taxa references from CWE IDs."""
    return [{"id": cwe_id, "toolComponent": {"name": "cwe"}} for cwe_id in cwe_ids]


def _sarif_fixes(remediation: str | None) -> list[dict[str, Any]] | None:
    """Build SARIF fixes from remediation."""
    if not remediation:
        return None
    return [{"description": {"text": remediation}}]


def _sarif_rule(finding: Finding) -> dict[str, Any]:
    """Build SARIF rule definition from finding."""
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": finding.title,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "defaultConfiguration": {"level": SEVERITY_TO_SARIF[finding.severity]},
        "properties": {"tags": [finding.rule_id, finding.protocol]},
    }
    if finding.references:
        rule["helpUri"] = finding.references[0]
    return rule


def _sarif_result(result: ScanResult, finding: Finding, rule_index: int) -> dict[str, Any]:
    """Build SARIF result from finding."""
    sarif_result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": SEVERITY_TO_SARIF[finding.severity],
        "message": {"text": finding.description},
        "locations": [_sarif_location(result)],
    }

    # CWE taxonomy references
    if finding.cwe_ids:
        sarif_result["taxa"] = _sarif_taxa(finding.cwe_ids)

    # Remediation
    fixes = _sarif_fixes(finding.remediation)
    if fixes:
        sarif_result["fixes"] = fixes

    # Fingerprint for deduplication
    meta = finding_meta(result, finding)
    if "finding_hash" in meta:
        sarif_result["fingerprints"] = {"finding_hash": meta["finding_hash"]}

    # All metadata in properties
    sarif_result["properties"] = meta

    return sarif_result


def _build_sarif_log(result: ScanResult) -> dict[str, Any]:
    """Build complete SARIF log structure."""
    # Deduplicate rules by rule_id
    rules_by_id: dict[str, dict[str, Any]] = {}
    for finding in result.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = _sarif_rule(finding)

    rules = list(rules_by_id.values())
    rule_index_map = {rule["id"]: idx for idx, rule in enumerate(rules)}

    # Build results sorted by finding_hash for determinism
    results = []
    for finding in sorted(
        result.findings,
        key=lambda f: finding_meta(result, f).get("finding_hash", ""),
    ):
        results.append(_sarif_result(result, finding, rule_index_map[finding.rule_id]))

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QuReddy",
                        "version": result.scan.scanner_version,
                        "semanticVersion": result.scan.scanner_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "taxonomies": [
                    {
                        "name": "cwe",
                        "organization": "MITRE",
                        "shortDescription": {"text": "Common Weakness Enumeration"},
                        "informationUri": "https://cwe.mitre.org/",
                    }
                ],
                "automationDetails": {
                    "id": result.scan.scan_id,
                    "guid": result.scan.scan_id,
                },
                "results": results,
            }
        ],
    }


def render_sarif(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render ScanResult as SARIF 2.1.0 JSON."""
    target = stream if stream is not None else sys.stdout
    sarif_log = _build_sarif_log(result)
    json.dump(sarif_log, target, ensure_ascii=True, indent=2)
    target.write("\n")
