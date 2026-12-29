# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Typed IKE probe rows for CBOM scan metadata and occurrence context."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, Finding, ScanResult


def ike_references(finding: Finding) -> str:
    """Keep registered migration guidance attached to its IKEv1 finding."""
    if finding.rule_id != "ike.v1.present":
        return ""
    return "".join(f"\nReference: {url}" for url in finding.references if url.isprintable())


def add_ike_probe_properties(bom: Bom, result: ScanResult, *, reproducible: bool) -> None:
    """Keep IKE mode/failure rows when no crypto component exists to own them."""
    for mode, evidence in _mode_records(result).items():
        prefix = f"qureddy:ike.{mode}."
        for field, value in _probe_values(evidence):
            bom.metadata.properties.add(Property(name=prefix + field, value=value))
        if not reproducible and evidence.duration_ms is not None:
            bom.metadata.properties.add(
                Property(name=prefix + "duration_ms", value=str(evidence.duration_ms))
            )


def _mode_records(result: ScanResult) -> dict[str, Evidence]:
    """Select one canonical mode row for each IKE exchange mode."""
    return {
        evidence.ike_exchange_mode.value: evidence
        for evidence in result.evidence
        if evidence.protocol == "ike"
        and evidence.evidence_type.startswith("ike.mode.")
        and evidence.ike_exchange_mode is not None
    }


def _probe_values(evidence: Evidence) -> tuple[tuple[str, str], ...]:
    """Return stable, path-free IKE metadata values."""
    return (
        ("transport", evidence.transport.value if evidence.transport else "unknown"),
        ("probe_state", evidence.probe_state.value if evidence.probe_state else "unknown"),
        ("attempt_number", _text(evidence.attempt_number)),
        ("return_code", _text(evidence.return_code)),
        ("probe_identity", evidence.probe_identity or "unknown"),
    )


def _text(value: object) -> str:
    """Render an optional scalar without leaking Python's ``None`` spelling."""
    return "unknown" if value is None else str(value)
