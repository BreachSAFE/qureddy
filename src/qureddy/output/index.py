# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical records → linked report indexes, assessment identity and TLS presentation order."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from qureddy.core.asset_identity import WALLET_SCHEMES
from qureddy.core.email_scope import primary_delivery

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult


def wallet_account(result: ScanResult) -> Asset | None:
    """A wallet scan assesses its single account and records the provider separately."""
    if result.target.subject is None:
        return None
    (account,) = result.assets
    return account


def wallet_identity(result: ScanResult) -> dict[str, str]:
    """Collect the recorded account and address properties for CBOM projection."""
    if result.target.scheme not in WALLET_SCHEMES:
        return {}
    values = {"scheme": result.target.scheme}
    if result.target.subject:
        values["subject"] = result.target.subject
    for finding in result.findings:
        if finding.finding_type in {"chain", "script.type", "address.encoding", "network"}:
            _name, separator, value = finding.title.partition(": ")
            if separator and value:
                values[finding.finding_type] = value
    return values


def in_wire_order(result: ScanResult) -> ScanResult:
    """Restore a presented TLS chain without moving unrelated evidence or changing IDs."""
    if result.target.scheme != "tls":
        return result
    positions = [
        (index, cert.chain.wire_index)
        for index, item in enumerate(result.evidence)
        if (cert := item.certificate_record) is not None and cert.chain is not None
    ]
    ordered = sorted(positions, key=lambda pair: pair[1])
    if positions == ordered:
        return result
    # A partially parsed chain can have gaps. Never treat a wire index as an
    # evidence offset, or detach an unreadable PEM from its original record.
    rows = list(result.evidence)
    for (slot, _), (source, _) in zip(positions, ordered, strict=True):
        rows[slot] = result.evidence[source]
    return result.model_copy(update={"evidence": tuple(rows)})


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
        """Resolve the assessed account, selected delivery or scan target."""
        if account := wallet_account(self.result):
            return account.locator
        summary = self.result.summary
        chosen = primary_delivery(summary.delivery_scores)
        if chosen is None or chosen[1] != summary.quscore:
            return self.result.target.locator
        source = self.evidence.get(chosen[0])
        if source is None:
            raise ValueError("Run assessment references missing delivery evidence")
        return self.assets[source.asset_id].locator


def assessed_delivery_locator(result: ScanResult) -> str | None:
    """Identify a graded child even when two receipts earned the same points."""
    if not result.summary.delivery_scores:
        return None
    locator = build_index(result).assessment_locator()
    return locator if locator != result.target.locator else None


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
