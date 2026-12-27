# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Strict Nuclei ResultEvent JSONL adapter (#1310).

Pydantic-typed adapter for Nuclei's ResultEvent contract:
https://pkg.go.dev/github.com/projectdiscovery/nuclei/v3/pkg/output

Canonical finding → template-id and meta → one Nuclei JSONL event

Critical contract rules:
- port is a string
- url is the contacted endpoint (base URL)
- wallet account goes in matched-at and meta
- absent fields are omitted, never null
- QuReddy metadata goes in top-level meta
- no scan_summary line
- no top-level custom finding_hash
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from typing import IO, TYPE_CHECKING, Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from qureddy.core.cwe import impact_for_cwe  # noqa: F401 - used in tests
from qureddy.core.finding_identity import email_outcome_hash, finding_hash
from qureddy.output._finding_common import ike_metadata
from qureddy.output._nuclei_common import _ip_or_none, _nuclei_type

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Finding, ScanResult


class NucleiClassification(BaseModel):
    """Nuclei classification block with hyphenated aliases."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    cwe_id: Annotated[list[str] | None, Field(alias="cwe-id")] = None
    cvss_metrics: Annotated[str | None, Field(alias="cvss-metrics")] = None
    cvss_score: Annotated[float | None, Field(alias="cvss-score")] = None


class NucleiInfo(BaseModel):
    """Nuclei info block."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    name: str
    severity: str
    description: str
    tags: list[str]
    reference: list[str] | None = None
    remediation: str | None = None
    classification: NucleiClassification | None = None


class NucleiEvent(BaseModel):
    """Nuclei ResultEvent contract.

    See: https://pkg.go.dev/github.com/projectdiscovery/nuclei/v3/pkg/output
    """

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    template_id: Annotated[str, Field(alias="template-id")]
    type: str
    host: str
    matched_at: Annotated[str, Field(alias="matched-at")]
    url: str | None = None
    port: str | None = None
    ip: str | None = None
    timestamp: datetime
    matcher_name: Annotated[str | None, Field(alias="matcher-name")] = None
    matcher_status: Annotated[bool | None, Field(alias="matcher-status")] = None
    extracted_results: Annotated[list[str] | None, Field(alias="extracted-results")] = None
    info: NucleiInfo
    meta: dict[str, Any] | None = None


def _unique_template_id(finding: Finding, assets: tuple[Asset, ...] = ()) -> str:
    """Keep the rule and its discriminator visible in the tool ID (#1318).

    Template IDs can repeat across runtimes and ports. The matcher carries
    canonical identity independently of which fields a rule exposes.
    """
    if digest := email_outcome_hash(finding, assets):
        return f"{finding.rule_id}:{digest}"
    discriminator = finding.protocol_version or finding.algorithm or finding.negotiated_group
    if discriminator:
        return f"{finding.rule_id}:{discriminator}"
    return finding.rule_id


def _extracted_results(finding: Finding) -> list[str]:
    return [
        value
        for value in (finding.algorithm, finding.protocol_version, finding.negotiated_group)
        if value is not None
    ]


def _synthesize_description(result: ScanResult, finding: Finding) -> str:
    """Synthesize an intelligent description combining observation and impact.

    DefectDojo's Impact field is read-only, so we write a concise, high-signal
    description that integrates the what (observation) and why (consequence).
    """
    desc = finding.description
    if result.target.scheme == "email" and finding.evidence_ids:
        desc += " Evidence: " + ", ".join(finding.evidence_ids)

    # Map CWE to concise impact statement
    impact_suffix = ""
    if finding.cwe_ids:
        cwe = finding.cwe_ids[0]
        if cwe == "CWE-327":
            impact_suffix = "Enables decryption of sensitive data."
        elif cwe == "CWE-757":
            impact_suffix = "Allows downgrade to weaker cryptography."
        elif cwe == "CWE-326":
            impact_suffix = "Insufficient strength against modern attacks."
        elif cwe == "CWE-328":
            impact_suffix = "Enables signature forgery."
    if not impact_suffix:
        impact_suffix = "Review for crypto-agility gaps."

    return f"{desc} {impact_suffix}"


def _nuclei_info(result: ScanResult, finding: Finding) -> NucleiInfo:
    classification = NucleiClassification(
        cwe_id=list(finding.cwe_ids) if finding.cwe_ids else None,
        cvss_metrics=finding.cvss_metrics,
        cvss_score=finding.cvss_score,
    )
    classification_data = classification.model_dump(by_alias=True, exclude_none=True)
    description = _synthesize_description(result, finding)
    return NucleiInfo(
        name=finding.title,
        severity=finding.severity.value,
        description=description,
        tags=["BreachSAFE", "QuReddy", "pqc", result.scan.scanner_name, finding.finding_type],
        reference=list(finding.references) if finding.references else None,
        remediation=finding.remediation,
        classification=classification if classification_data else None,
    )


def _nuclei_meta(result: ScanResult, finding: Finding) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "qureddy:finding_id": finding.id,
        "qureddy:finding_hash": finding.finding_hash or finding_hash(result.target, finding),
        "qureddy:asset_id": finding.asset_id,
        "qureddy:evidence_ids": list(finding.evidence_ids),
        "qureddy:scan_id": result.scan.scan_id,
        "qureddy:readiness": finding.readiness.value,
        "qureddy:protocol_identifiers": [
            identifier.model_dump(mode="json") for identifier in finding.protocol_identifiers
        ],
    }
    if finding.classical_security_level is not None:
        meta["qureddy:classical_security_level"] = finding.classical_security_level
    if finding.classification_status is not None:
        meta["qureddy:classification_status"] = finding.classification_status.value
    if finding.dkim is not None:
        # matcher-status describes the event. The verifier verdict and method
        # policy belong to the signature and can disagree even on a successful match.
        meta["qureddy:dkim"] = finding.dkim.model_dump(mode="json", exclude_none=True)
    # Keep the scoped assessment separate from event severity and template identity.
    for key, value in (ike_metadata(finding) | result.quscore_metadata_for(finding)).items():
        meta[f"qureddy:{key}"] = value
    if finding.algorithm:
        meta["qureddy:algorithm"] = finding.algorithm
    if result.target.subject:
        meta["qureddy:target_subject"] = result.target.subject
    return meta


def nuclei_event(result: ScanResult, finding: Finding) -> NucleiEvent:
    """Build a typed NucleiEvent from a QuReddy finding."""
    target = result.target

    endpoint = target.host if target.port is None else f"{target.host}:{target.port}"
    subject = target.subject or endpoint

    extracted = _extracted_results(finding)
    # DefectDojo groups on matcher-name before import and then uses it as
    # component_name. Both steps discard meta and can ignore the target port.
    meta = _nuclei_meta(result, finding)

    return NucleiEvent(
        template_id=_unique_template_id(finding, result.assets),
        type=_nuclei_type(target.scheme),
        host=endpoint,
        matched_at=subject,
        url=target.locator,
        port=str(target.port) if target.port is not None else None,
        ip=_ip_or_none(target.host),
        timestamp=result.scan.completed_at,
        matcher_name=meta["qureddy:finding_hash"],
        matcher_status=True,
        extracted_results=extracted or None,
        info=_nuclei_info(result, finding),
        meta=meta,
    )


def render_nuclei_jsonl(result: ScanResult, stream: IO[str] | None = None) -> None:
    """Emit strict Nuclei ResultEvent JSONL.

    - No scan_summary line
    - No top-level finding_hash (moved to meta)
    - Null values omitted via Pydantic exclude_none
    - port as string
    """
    target = stream if stream is not None else sys.stdout

    events = [nuclei_event(result, finding) for finding in result.findings]
    # Sort by finding_hash for deterministic output
    for event in sorted(
        events, key=lambda e: e.meta.get("qureddy:finding_hash", "") if e.meta else ""
    ):
        json.dump(
            event.model_dump(by_alias=True, exclude_none=True, mode="json"),
            target,
            ensure_ascii=True,
            separators=(",", ":"),
        )
        target.write("\n")
