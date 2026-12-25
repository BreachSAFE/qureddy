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

from qureddy.core.finding_identity import finding_hash
from qureddy.core.ids import require_finding_hash
from qureddy.output._nuclei_common import _ip_or_none, _nuclei_type

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult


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


def _unique_template_id(finding: Finding) -> str:
    """Build a unique template-id to prevent DefectDojo deduplication (#1318).

    DefectDojo deduplicates by template-id + host + matched-at. Multiple findings
    with the same rule_id (e.g., tls.legacy.protocol_offered for TLSv1 and TLSv1.1)
    collapse into one. Append the discriminator to preserve distinct findings.
    """
    # SMTP outcomes can share a TLS version or have no version at all.
    # Keep the same identity as the other projections for both email rules.
    if finding.dkim is not None or finding.rule_id == "email.smtp.session":
        return f"{finding.rule_id}:{require_finding_hash(finding)}"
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


def _nuclei_info(result: ScanResult, finding: Finding) -> NucleiInfo:
    classification = NucleiClassification(
        cwe_id=list(finding.cwe_ids) if finding.cwe_ids else None,
        cvss_metrics=finding.cvss_metrics,
        cvss_score=finding.cvss_score,
    )
    classification_data = classification.model_dump(by_alias=True, exclude_none=True)
    description = finding.description
    if result.target.scheme == "email":
        # The DefectDojo Nuclei importer retains descriptions but drops event.meta.
        description += "\nEvidence IDs: " + ", ".join(finding.evidence_ids)
    return NucleiInfo(
        name=finding.title,
        severity=finding.severity.value,
        description=description,
        tags=["pqc", result.scan.scanner_name, finding.finding_type],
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
    meta.update(_ike_metadata(finding))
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
    first_extracted = next(iter(extracted), None)

    return NucleiEvent(
        template_id=_unique_template_id(finding),
        type=_nuclei_type(target.scheme),
        host=endpoint,
        matched_at=subject,
        url=target.locator,
        port=str(target.port) if target.port is not None else None,
        ip=_ip_or_none(target.host),
        timestamp=result.scan.completed_at,
        matcher_name=first_extracted,
        matcher_status=True,
        extracted_results=extracted or None,
        info=_nuclei_info(result, finding),
        meta=_nuclei_meta(result, finding),
    )


def _ike_metadata(finding: Finding) -> dict[str, Any]:
    """Return present typed IKE fields for strict Nuclei metadata."""
    metadata: dict[str, Any] = {}
    if finding.ike_exchange_mode is not None:
        metadata["qureddy:ike_exchange_mode"] = finding.ike_exchange_mode.value
    if finding.ike_exchange_modes:
        metadata["qureddy:ike_exchange_modes"] = [mode.value for mode in finding.ike_exchange_modes]
    if finding.transport is not None:
        metadata["qureddy:transport"] = finding.transport.value
    if finding.probe_state is not None:
        metadata["qureddy:probe_state"] = finding.probe_state.value
    if finding.attempt_number is not None:
        metadata["qureddy:attempt_number"] = finding.attempt_number
    if finding.return_code is not None:
        metadata["qureddy:return_code"] = finding.return_code
    if finding.duration_ms is not None:
        metadata["qureddy:duration_ms"] = finding.duration_ms
    if finding.probe_identity is not None:
        metadata["qureddy:probe_identity"] = finding.probe_identity
    return metadata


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
