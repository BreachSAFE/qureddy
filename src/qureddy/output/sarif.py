# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SARIF 2.1.0 output adapter for SIEM/SOAR integration and GitHub Security tab."""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING

from qureddy import __version__
from qureddy.core.vocabulary import Severity

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult

# SARIF 2.1.0 level mapping per OASIS specification
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "none",
}


def render_sarif(
    result: ScanResult, stream: IO[str] | None = None, *, compact: bool = False
) -> None:
    """Render a ScanResult as SARIF 2.1.0 JSON.

    Uses logicalLocations with kind="endpoint" for network scan findings per
    SARIF spec guidance for non-file-based analysis tools.
    """
    target_stream = stream if stream is not None else sys.stdout
    sarif_log = _build_sarif_log(result)
    if compact:
        json.dump(sarif_log, target_stream, separators=(",", ":"), ensure_ascii=True)
    else:
        json.dump(sarif_log, target_stream, indent=2, ensure_ascii=True)
    target_stream.write("\n")


def _build_sarif_log(result: ScanResult) -> dict:
    """Build the complete SARIF log structure."""
    rules = _build_rules(result.findings)
    results = [_finding_to_result(f, result) for f in result.findings]

    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qureddy",
                        "version": __version__,
                        "informationUri": "https://github.com/BreachSAFE/qureddy",
                        "rules": rules,
                    }
                },
                "results": results,
                "taxonomies": _build_taxonomies(result.findings),
            }
        ],
    }


def _build_rules(findings: tuple[Finding, ...]) -> list[dict]:
    """Build SARIF rules array from unique rule IDs in findings."""
    seen: dict[str, dict] = {}
    for finding in findings:
        if finding.rule_id in seen:
            continue
        rule = {
            "id": finding.rule_id,
            "name": finding.finding_type,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.description},
            "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
        }
        if finding.cwe_ids:
            rule["relationships"] = [
                {
                    "target": {"id": cwe_id, "toolComponent": {"name": "CWE"}},
                    "kinds": ["superset"],
                }
                for cwe_id in finding.cwe_ids
            ]
        seen[finding.rule_id] = rule
    return list(seen.values())


def _finding_to_result(finding: Finding, result: ScanResult) -> dict:
    """Convert one Finding to a SARIF result object."""
    asset = _find_asset(finding.asset_id, result.assets)
    sarif_result: dict = {
        "ruleId": finding.rule_id,
        "level": _SARIF_LEVEL[finding.severity],
        "message": {"text": finding.title},
        "locations": [_build_location(asset, result)],
    }
    if finding.evidence_ids:
        sarif_result["relatedLocations"] = [
            _evidence_to_related_location(eid, i, result)
            for i, eid in enumerate(finding.evidence_ids)
        ]
    # Add quantum-specific properties
    props: dict = {}
    if finding.algorithm:
        props["algorithm"] = finding.algorithm
    if finding.nist_quantum_security_level is not None:
        props["nist_quantum_security_level"] = finding.nist_quantum_security_level
    if finding.classical_security_level is not None:
        props["classical_security_level"] = finding.classical_security_level
    if finding.readiness:
        props["quantum_readiness"] = finding.readiness.value
    if props:
        sarif_result["properties"] = props
    # Add CWE taxa references
    if finding.cwe_ids:
        sarif_result["taxa"] = [
            {"id": cwe_id, "toolComponent": {"name": "CWE"}}
            for cwe_id in finding.cwe_ids
        ]
    return sarif_result


def _build_location(asset: Asset | None, result: ScanResult) -> dict:
    """Build a SARIF location for a network endpoint."""
    locator = asset.locator if asset else result.target.locator
    display = asset.display_name if asset else result.target.locator
    return {
        "logicalLocations": [
            {
                "fullyQualifiedName": locator,
                "kind": "endpoint",
                "name": display,
            }
        ]
    }


def _evidence_to_related_location(
    evidence_id: str, index: int, result: ScanResult
) -> dict:
    """Convert evidence to a SARIF relatedLocation."""
    evidence = _find_evidence(evidence_id, result.evidence)
    message = evidence.evidence_type if evidence else evidence_id
    locator = result.target.locator
    if evidence:
        asset = _find_asset(evidence.asset_id, result.assets)
        if asset:
            locator = asset.locator
    return {
        "id": index,
        "message": {"text": message},
        "logicalLocations": [{"fullyQualifiedName": locator, "kind": "endpoint"}],
    }


def _build_taxonomies(findings: tuple[Finding, ...]) -> list[dict]:
    """Build CWE taxonomy reference if any findings have CWE IDs."""
    cwe_ids: set[str] = set()
    for finding in findings:
        cwe_ids.update(finding.cwe_ids)
    if not cwe_ids:
        return []
    return [
        {
            "name": "CWE",
            "version": "4.14",
            "informationUri": "https://cwe.mitre.org/",
            "taxa": [{"id": cwe_id} for cwe_id in sorted(cwe_ids)],
        }
    ]


def _find_asset(asset_id: str, assets: tuple[Asset, ...]) -> Asset | None:
    """Find an asset by ID."""
    for asset in assets:
        if asset.id == asset_id:
            return asset
    return None


def _find_evidence(evidence_id: str, evidence: tuple[Evidence, ...]) -> Evidence | None:
    """Find evidence by ID."""
    for item in evidence:
        if item.id == evidence_id:
            return item
    return None
