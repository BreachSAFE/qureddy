# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Strict Nuclei ResultEvent JSONL adapter (#1310).

Pydantic-typed adapter for Nuclei's ResultEvent contract:
https://pkg.go.dev/github.com/projectdiscovery/nuclei/v3/pkg/output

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

import ipaddress
import json
import sys
from datetime import datetime
from typing import IO, TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from qureddy.core.finding_identity import finding_hash

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult, ScanTarget


def _ip_or_none(host: str) -> str | None:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


#: Scheme to nuclei template type.
_NUCLEI_TYPES: dict[str, str] = {
    "tls": "ssl",
    "ssh": "ssh",
    "ike": "ike",
    "btc": "wallet",
    "eth": "wallet",
}


def _nuclei_type(scheme: str) -> str:
    return _NUCLEI_TYPES.get(scheme, scheme)


class NucleiClassification(BaseModel):
    """Nuclei classification block with hyphenated aliases."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    cwe_id: list[str] | None = Field(default=None, serialization_alias="cwe-id")
    cvss_metrics: str | None = Field(default=None, serialization_alias="cvss-metrics")
    cvss_score: float | None = Field(default=None, serialization_alias="cvss-score")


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

    template_id: str = Field(serialization_alias="template-id")
    type: str
    host: str
    matched_at: str = Field(serialization_alias="matched-at")
    url: str | None = None
    port: str | None = None
    ip: str | None = None
    timestamp: datetime
    matcher_name: str | None = Field(default=None, serialization_alias="matcher-name")
    matcher_status: bool | None = Field(default=None, serialization_alias="matcher-status")
    extracted_results: list[str] | None = Field(
        default=None, serialization_alias="extracted-results"
    )
    info: NucleiInfo
    meta: dict[str, Any] | None = None


def _unique_template_id(finding: Finding) -> str:
    """Build a unique template-id to prevent DefectDojo deduplication (#1318).

    DefectDojo deduplicates by template-id + host + matched-at. Multiple findings
    with the same rule_id (e.g., tls.legacy.protocol_offered for TLSv1 and TLSv1.1)
    collapse into one. Append the discriminator to preserve distinct findings.
    """
    discriminator = finding.protocol_version or finding.algorithm or finding.negotiated_group
    if discriminator:
        return f"{finding.rule_id}:{discriminator}"
    return finding.rule_id


def nuclei_event(result: ScanResult, finding: Finding) -> NucleiEvent:
    """Build a typed NucleiEvent from a QuReddy finding."""
    target: ScanTarget = result.target

    endpoint = f"{target.host}:{target.port}"
    subject = target.subject or endpoint

    extracted = [
        value
        for value in (finding.algorithm, finding.protocol_version, finding.negotiated_group)
        if value is not None
    ]
    first_extracted = next(iter(extracted), None)

    # Build classification, omitting None values via Pydantic
    classification = NucleiClassification(
        cwe_id=list(finding.cwe_ids) if finding.cwe_ids else None,
        cvss_metrics=finding.cvss_metrics,
        cvss_score=finding.cvss_score,
    )
    # Only include classification if it has any non-None fields
    classification_data = classification.model_dump(by_alias=True, exclude_none=True)
    classification_or_none = classification if classification_data else None

    info = NucleiInfo(
        name=finding.title,
        severity=finding.severity.value,
        description=finding.description,
        tags=["pqc", result.scan.scanner_name, finding.finding_type],
        reference=list(finding.references) if finding.references else None,
        remediation=finding.remediation,
        classification=classification_or_none,
    )

    # QuReddy metadata in top-level meta
    meta: dict[str, Any] = {
        "qureddy:finding_hash": finding_hash(target, finding),
        "qureddy:scan_id": result.scan.scan_id,
        "qureddy:readiness": finding.readiness.value,
    }
    if finding.algorithm:
        meta["qureddy:algorithm"] = finding.algorithm
    if target.subject:
        meta["qureddy:target_subject"] = target.subject

    return NucleiEvent(
        template_id=_unique_template_id(finding),
        type=_nuclei_type(target.scheme),
        host=endpoint,
        matched_at=subject,
        url=target.locator,
        port=str(target.port),
        ip=_ip_or_none(target.host),
        timestamp=result.scan.completed_at,
        matcher_name=first_extracted,
        matcher_status=True,
        extracted_results=extracted if extracted else None,
        info=info,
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
