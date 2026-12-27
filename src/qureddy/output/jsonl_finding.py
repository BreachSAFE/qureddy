# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Finding records for the QuReddy JSONL projection."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.finding_identity import finding_hash
from qureddy.output._finding_common import event_index
from qureddy.output._nuclei_common import _ip_or_none, _nuclei_type
from qureddy.output.jsonl_metadata import finding_classification, finding_metadata

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult
    from qureddy.output.index import RenderIndex


def finding_record(
    result: ScanResult, finding: Finding, *, index: RenderIndex | None = None
) -> dict[str, Any]:
    """Project one domain finding into the QuReddy JSONL contract."""
    extracted = _extracted_values(finding)
    # Wallet scans identify by subject (account), not the indexer endpoint.
    host = result.target.host
    port = result.target.port
    identity = result.target.subject or (host if port is None else f"{host}:{port}")
    record: dict[str, Any] = {
        "template-id": finding.rule_id,
        "type": _nuclei_type(result.target.scheme),
        "host": identity,
        "matched-at": identity,
        "url": result.target.locator,
        **({"port": str(port)} if port is not None else {}),
        "timestamp": result.scan.completed_at.isoformat(),
        "matcher-status": True,
        "extracted-results": extracted,
        "finding_hash": finding.finding_hash or finding_hash(result.target, finding),
        "info": {
            "name": finding.title,
            "severity": finding.severity.value,
            "description": finding.description,
            "tags": ["pqc", result.scan.scanner_name, finding.finding_type],
            "classification": finding_classification(finding),
            "metadata": finding_metadata(event_index(result, index), finding),
        },
    }
    optional = _optional_fields(result, finding, extracted)
    info_fields = optional.pop("info", None)
    if info_fields is not None:
        record["info"].update(info_fields)
    record.update(optional)
    return record


def _extracted_values(finding: Finding) -> list[str]:
    """Return the Nuclei extracted-results values in stable order."""
    return [
        value
        for value in (finding.algorithm, finding.protocol_version, finding.negotiated_group)
        if value is not None
    ]


def _optional_fields(result: ScanResult, finding: Finding, extracted: list[str]) -> dict[str, Any]:
    """Build optional Nuclei fields without null values."""
    fields: dict[str, Any] = {}
    ip = _ip_or_none(result.target.host)
    if ip is not None:
        fields["ip"] = ip
    matcher_name = next(iter(extracted), None)
    if matcher_name is not None:
        fields["matcher-name"] = matcher_name
    if finding.references:
        fields["info"] = {"reference": list(finding.references)}
    if finding.remediation:
        fields.setdefault("info", {})["remediation"] = finding.remediation
    return fields
