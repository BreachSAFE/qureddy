# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SARIF 2.1.0 output format renderer.

ScanSummary → independent signature observations and score in the run property bag
Actual findings → SARIF results with stable rule IDs and fingerprints
"""

from __future__ import annotations

import json
import sys
from typing import IO, TYPE_CHECKING, Any
from uuid import NAMESPACE_URL, uuid5

from qureddy.core.dnssec import DNSSEC_BOGUS_RULE
from qureddy.core.finding_identity import finding_hash
from qureddy.output._finding_common import SEVERITY_TO_SARIF, finding_meta
from qureddy.output.index import build_index

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Finding, ScanResult
    from qureddy.output.index import RenderIndex

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_INFO_URI = "https://breachsafe.io/qureddy"
_CWE_TAXONOMY = "CWE"


def _sarif_location(result: ScanResult, asset: Asset) -> dict[str, Any]:
    """Keep child deliveries distinct while retaining the endpoint for domain observations."""
    target = result.target
    endpoint = target.host if target.port is None else f"{target.host}:{target.port}"
    use_asset = asset.locator != target.locator or target.scheme == "cert"
    location: dict[str, Any] = {
        "physicalLocation": {"artifactLocation": {"uri": asset.locator}},
        "logicalLocations": [
            {
                "name": asset.display_name if use_asset else target.host,
                "kind": asset.asset_type if use_asset else "endpoint",
                "fullyQualifiedName": asset.locator if use_asset else endpoint,
            }
        ],
    }
    return location


def _sarif_taxonomy(cwe_ids: set[str]) -> dict[str, Any]:
    """Declare each referenced weakness once, including an empty taxa list for unmapped runs."""
    return {
        "name": _CWE_TAXONOMY,
        "taxa": [{"id": cwe_id} for cwe_id in sorted(cwe_ids)],
        "organization": "MITRE",
        "shortDescription": {"text": "Common Weakness Enumeration"},
        "informationUri": "https://cwe.mitre.org/",
    }


def _sarif_taxa(cwe_ids: tuple[str, ...]) -> list[dict[str, Any]]:
    """Point rules and results at the same case-sensitive taxonomy in run.taxonomies."""
    return [
        {"id": cwe_id, "toolComponent": {"name": _CWE_TAXONOMY, "index": 0}} for cwe_id in cwe_ids
    ]


def _sarif_rule(finding: Finding) -> dict[str, Any]:
    """Keep individual signatures and DNS questions out of shared rule descriptions."""
    name = title = finding.title
    description = finding.description
    if finding.dkim is not None:
        name = "DkimSignature"
        title = "DKIM signature assessment"
        description = "Reports DKIM verification and policy checks for the signing method and key."
    elif finding.rule_id == DNSSEC_BOGUS_RULE:
        name = "DnssecBogus"
        title = "DNSSEC validation failure or reported diagnostic"
        description = (
            "A DNSSEC check failed or a resolver reported a validation problem. "
            "An extended DNS error alone leaves the validation status indeterminate."
        )
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": name,
        "shortDescription": {"text": title},
        "fullDescription": {"text": description},
        "properties": {"tags": [finding.rule_id, finding.protocol]},
    }
    # A signature's method determines its references and can change its severity.
    if finding.dkim is None:
        rule["defaultConfiguration"] = {"level": SEVERITY_TO_SARIF[finding.severity]}
        if finding.references:
            rule["helpUri"] = finding.references[0]
    if finding.cwe_ids:
        rule["relationships"] = [
            {"target": taxon, "kinds": ["superset"]} for taxon in _sarif_taxa(finding.cwe_ids)
        ]
    return rule


def _sarif_result(index: RenderIndex, finding: Finding, rule_index: int) -> dict[str, Any]:
    """SARIF 2.1.0 §3.27.9 defaults an omitted kind to fail, even at level none."""
    result = index.result
    meta = finding_meta(result, finding)
    level = SEVERITY_TO_SARIF[finding.severity]
    kind = "informational"
    if dkim := finding.dkim:
        meta["dkim"] = dkim.model_dump(mode="json")
        if finding.references:
            meta["references"] = list(finding.references)
        kind = dkim.verdict if dkim.verdict in {"pass", "fail"} else "open"

    sarif_result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        # A verified signature can still violate signing policy and require action.
        "kind": "fail" if level != "none" else kind,
        "level": level,
        "message": {"text": finding.description},
        "locations": [_sarif_location(result, index.assets[finding.asset_id])],
    }

    # CWE taxonomy references
    if finding.cwe_ids:
        sarif_result["taxa"] = _sarif_taxa(finding.cwe_ids)

    # SARIF fixes require artifact edits. Retain prose in properties instead.
    if finding.remediation:
        meta["remediation"] = finding.remediation
    sarif_result["fingerprints"] = {"finding_hash": meta["finding_hash"]}
    sarif_result["properties"] = meta
    return sarif_result


def _sarif_tool(result: ScanResult, rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Associate each rule with the version that produced this report."""
    return {
        "driver": {
            "name": "QuReddy",
            "version": result.scan.scanner_version,
            "semanticVersion": result.scan.scanner_version,
            "informationUri": TOOL_INFO_URI,
            "rules": rules,
        }
    }


def _build_sarif_log(result: ScanResult) -> dict[str, Any]:
    """Retain the run assessment even when no finding produced an alert."""
    index = build_index(result)
    rules_by_id: dict[str, dict[str, Any]] = {}
    cwe_ids: set[str] = set()
    for finding in result.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = _sarif_rule(finding)
            cwe_ids.update(finding.cwe_ids)

    rules = list(rules_by_id.values())
    indices = {rule["id"]: idx for idx, rule in enumerate(rules)}
    ordered = sorted(result.findings, key=lambda f: finding_hash(result.target, f))
    run: dict[str, Any] = {
        "tool": _sarif_tool(result, rules),
        "taxonomies": [_sarif_taxonomy(cwe_ids)],
        "automationDetails": {
            "id": result.scan.scan_id,
            "guid": str(uuid5(NAMESPACE_URL, f"urn:qureddy:scan:{result.scan.scan_id}")),
        },
        "results": [_sarif_result(index, f, indices[f.rule_id]) for f in ordered],
        "properties": {"qureddy:target.locator": result.target.locator},
    }
    if result.target.scheme == "dns":
        # An inventory can have observations without any SARIF result.
        run["properties"]["qureddy:dns_evidence"] = [
            item.model_dump(mode="json") for item in result.evidence
        ]
    if observations := result.summary.signature_exposure:
        run["properties"]["qureddy:signature_exposure"] = [
            item.model_dump(mode="json") for item in observations
        ]
    if assessment := result.summary.quscore_metadata():
        run["properties"]["qureddy:assessment"] = assessment
        run["properties"]["qureddy:assessment.locator"] = index.assessment_locator()
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render_sarif(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Render ScanResult as SARIF 2.1.0 JSON."""
    target = stream if stream is not None else sys.stdout
    sarif_log = _build_sarif_log(result)
    json.dump(sarif_log, target, ensure_ascii=True, indent=2)
    target.write("\n")
