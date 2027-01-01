# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Typed IKE probe rows for CBOM scan metadata and occurrence context."""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.crypto_catalog.builtin import builtin_catalog

if TYPE_CHECKING:
    from collections.abc import Iterator

    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, Finding, ScanResult


def ike_references(finding: Finding) -> str:
    """Keep registered migration guidance attached to its IKEv1 finding."""
    if finding.rule_id != "ike.v1.present":
        return ""
    return "".join(f"\nReference: {url}" for url in finding.references if url.isprintable())


def add_ike_probe_properties(
    bom: Bom, result: ScanResult, evidence_keys: dict[str, str], *, reproducible: bool
) -> None:
    """Keep IKE mode/failure rows when no crypto component exists to own them."""
    installed = 0
    for evidence in result.evidence:
        if evidence.ike_installed:
            installed += 1
            _installed_properties(bom, evidence, evidence_keys[evidence.id], installed)
            continue
        mode = evidence.ike_exchange_mode
        if mode is None or evidence.protocol != "ike":
            continue
        transport = _text(evidence.transport)
        prefix = f"qureddy:ike.{mode.value}.{transport}.{_text(evidence.attempt_number)}."
        for field, value in _probe_values(
            evidence, evidence_keys[evidence.id], reproducible=reproducible
        ):
            bom.metadata.properties.add(Property(name=prefix + field, value=value))


def _installed_properties(bom: Bom, row: Evidence, ref: str, index: int) -> None:
    """Key each installed child separately from numbered discovery attempts."""
    if not row.ike_installed or not row.protocol_version:
        return
    prefix = f"qureddy:ike.{row.protocol_version.lower()}.udp.installed-{index}."
    detail = row.ike_installed.model_dump()
    detail.update(outcome="installed", evidence_id=ref)
    for field, value in detail.items():
        bom.metadata.properties.add(Property(name=prefix + field, value=str(value)))


def _probe_values(evidence: Evidence, ref: str, *, reproducible: bool) -> Iterator[tuple[str, str]]:
    """Use the same report references for the exchange table, findings and score."""
    if evidence.evidence_type == "ike.notify":
        yield from _notification_values(evidence, ref)
    elif evidence.evidence_type == "ike.addke.selected":
        # CycloneDX 1.7 has only a primary KE slot. Preserve the additional role per attempt.
        yield "addke1.group", str(evidence.ike_group_id)
        yield "addke1.algorithm", _text(evidence.algorithm)
        yield "addke1.evidence_id", ref
    elif evidence.evidence_type.startswith("ike.mode."):
        yield "evidence_id", ref
        yield "outcome", evidence.evidence_type.removeprefix("ike.mode.")
        yield "transport", _text(evidence.transport)
        yield "probe_state", _text(evidence.probe_state)
        yield "attempt_number", _text(evidence.attempt_number)
        if evidence.ike_session:
            session = evidence.ike_session
            yield "log_sha256", session.log_sha256
            yield "ike_proposal", session.ike_proposal
            yield "esp_proposal", session.esp_proposal
            yield "peer_authentication", session.peer_authentication
        else:
            yield "return_code", _text(evidence.return_code)
        yield "probe_identity", evidence.probe_identity or "unknown"
        if not reproducible and evidence.duration_ms is not None:
            yield "duration_ms", str(evidence.duration_ms)
        yield from _vendor_id_values(evidence)


def _vendor_id_values(evidence: Evidence) -> Iterator[tuple[str, str]]:
    """Carry each Vendor ID payload, what it is published for, and every source that publishes it."""
    for number, value in enumerate(evidence.ike_vendor_ids, start=1):
        yield f"vendor_id.{number}", value
        if named := builtin_catalog().resolve_vendor_id(value):
            yield f"vendor_id.{number}.published_for", named.published_for
            for position, ref in enumerate(named.source_refs, start=1):
                yield f"vendor_id.{number}.source.{position}", ref.source_id


def _notification_values(evidence: Evidence, ref: str) -> Iterator[tuple[str, str]]:
    """Carry the reported identifier and the exact evidence cited by the finding."""
    yield "notification_id", ref
    yield "notification", _text(evidence.algorithm)
    if evidence.ike_notify_code is not None:
        yield "notify_code", str(evidence.ike_notify_code)


def _text(value: object) -> str:
    """Render an optional scalar without leaking Python's ``None`` spelling."""
    if isinstance(value, Enum):
        return str(value.value)
    return "unknown" if value is None else str(value)


def ike_context_fields(evidence: Evidence, *, reproducible: bool) -> list[tuple[str, str]]:
    """Expose typed IKE context in CBOM occurrence provenance."""
    if evidence.ike_exchange_mode is None:
        return []
    fields = [
        ("ike_exchange_mode", evidence.ike_exchange_mode.value),
        ("transport", _text(evidence.transport)),
        ("probe_state", _text(evidence.probe_state)),
        ("probe_identity", evidence.probe_identity or "unknown"),
    ]
    if evidence.attempt_number is not None:
        fields.append(("attempt_number", str(evidence.attempt_number)))
    if evidence.probe_result is not None:
        return fields  # The shared probe projection adds exit code and timing once.
    if evidence.return_code is not None:
        fields.append(("return_code", str(evidence.return_code)))
    if not reproducible and evidence.duration_ms is not None:
        fields.append(("duration_ms", str(evidence.duration_ms)))
    return fields
