# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared canonical links for Rich, SARIF and OCSF projections."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from qureddy.core.email_scope import primary_delivery

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult


class _Identified(Protocol):
    """Minimal canonical record shape required by the render index."""

    id: str


@dataclass(frozen=True, slots=True)
class RenderIndex:
    """Indexes canonical records without copying the domain model."""

    result: ScanResult
    assets: dict[str, Asset]
    evidence: dict[str, Evidence]
    findings: dict[str, Finding]

    def assessment_locator(self) -> str:
        """Resolve the selected delivery after serialization, including tied grades."""
        summary = self.result.summary
        chosen = primary_delivery(summary.delivery_scores)
        if chosen is None or chosen[1] != summary.quscore:
            return self.result.target.locator
        source = self.evidence.get(chosen[0])
        if source is None:
            raise ValueError("Run assessment references missing delivery evidence")
        return self.assets[source.asset_id].locator


def build_index(result: ScanResult) -> RenderIndex:
    """Build and validate the referential graph used by report projections."""
    assets = _index_records(result.assets)
    evidence = _index_records(result.evidence)
    findings = _index_records(result.findings)
    _validate_links(assets, evidence, findings)
    return RenderIndex(result, assets, evidence, findings)


def _index_records[RecordT: _Identified](records: tuple[RecordT, ...]) -> dict[str, RecordT]:
    """Index canonical records and reject duplicate IDs before rendering."""
    indexed = {item.id: item for item in records}
    if len(indexed) != len(records):
        raise ValueError("Cannot render duplicate canonical record IDs")
    return indexed


def _validate_links(
    assets: dict[str, Asset],
    evidence: dict[str, Evidence],
    findings: dict[str, Finding],
) -> None:
    """Validate the canonical asset-to-evidence-to-finding graph."""
    for evidence_item in evidence.values():
        if evidence_item.asset_id not in assets:
            raise ValueError(
                f"Evidence {evidence_item.id} references missing asset {evidence_item.asset_id}"
            )
    for finding_item in findings.values():
        if finding_item.asset_id not in assets or any(
            ref not in evidence for ref in finding_item.evidence_ids
        ):
            raise ValueError(f"Finding {finding_item.id} has unresolved references")
