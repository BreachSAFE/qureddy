# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Reference indexes for the Rich4 projection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanResult

_COMPACT_IDENTIFIER_LENGTH = 30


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


def build_index(result: ScanResult) -> RenderIndex:
    """Build and validate the referential graph used by Rich4."""
    assets = _index_records(result.assets)
    evidence = _index_records(result.evidence)
    findings = _index_records(result.findings)
    _validate_links(assets, evidence, findings)
    return RenderIndex(result, assets, evidence, findings)


def _index_records[RecordT: _Identified](records: tuple[RecordT, ...]) -> dict[str, RecordT]:
    """Index canonical records and reject duplicate IDs before rendering."""
    indexed = {item.id: item for item in records}
    if len(indexed) != len(records):
        raise ValueError("Rich4 cannot render duplicate canonical record IDs")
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
                f"Rich4 evidence {evidence_item.id} references missing asset "
                f"{evidence_item.asset_id}"
            )
    for finding_item in findings.values():
        if finding_item.asset_id not in assets or any(
            ref not in evidence for ref in finding_item.evidence_ids
        ):
            raise ValueError(f"Rich4 finding {finding_item.id} has unresolved references")


def semantic_ref(prefix: str, value: str | None, fallback: str) -> str:
    """Create a readable label without replacing the canonical ID."""
    text = re.sub(r"[^a-z0-9]+", "-", (value or fallback).lower()).strip("-")
    label = text or "unknown"
    return f"{prefix}-{label}" if prefix else label


def short_identifier(value: str | None) -> str:
    """Keep terminal identifiers readable while preserving their identity shape."""
    if not value:
        return "—"
    if len(value) <= _COMPACT_IDENTIFIER_LENGTH:
        return value
    return f"{value[:18]}…{value[-10:]}"
