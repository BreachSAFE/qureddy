# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Parsed mode response -> probe state -> canonical observations and confidence."""

from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple

from qureddy.core.algorithm_profile import modp_group_bits
from qureddy.core.ciphers import transport_nist_level
from qureddy.core.ids import new_id
from qureddy.core.models import (
    Confidence,
    Evidence,
    FailureCategory,
    IkeExchangeMode,
    IkeProbeState,
    IkeTransport,
    ObservationType,
    ProbeResult,
)
from qureddy.scanners.ike.types import IKEParseStatus

if TYPE_CHECKING:
    from qureddy.scanners.ike.parser import ParsedIKEResponse


def _transport(nat_t: bool) -> IkeTransport:
    """Return the canonical transport label without exposing probe arguments."""
    return IkeTransport.NAT_T if nat_t else IkeTransport.UDP


def _probe_state(response: ParsedIKEResponse, probe_result: ProbeResult) -> IkeProbeState:
    """Map parser state to the public IKE probe-state vocabulary."""
    if probe_result.failure_category in {
        FailureCategory.IKE_OUTPUT_LIMIT,
        FailureCategory.IKE_OUTPUT_MALFORMED,
    }:
        # A parser-level failure is a failed probe, not a local inability to test.
        return IkeProbeState.FAILED
    if probe_result.failure_category is not None:
        return IkeProbeState.NOT_TESTABLE
    if response.status is IKEParseStatus.RESPONDED:
        # Only the Phase 1 policy was selected. Peer authentication is unobserved.
        return IkeProbeState.NEGOTIATED if response.has_main_selection else IkeProbeState.OFFERED
    return IkeProbeState.FAILED


class _IkeProbeFields(NamedTuple):
    """Path-free typed facts shared by every record from one probe."""

    ike_exchange_mode: IkeExchangeMode
    transport: IkeTransport
    probe_state: IkeProbeState
    attempt_number: int
    return_code: int
    duration_ms: int
    probe_identity: str


def _probe_fields(
    response: ParsedIKEResponse,
    *,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
    state: IkeProbeState,
) -> _IkeProbeFields:
    """Return path-free typed facts shared by every record from one probe."""
    transport = _transport(nat_t)
    return _IkeProbeFields(
        IkeExchangeMode(response.mode.value),
        transport,
        state,
        probe_result.attempt_number,
        probe_result.return_code,
        probe_result.duration_ms,
        f"{source}:{response.mode.value}:{transport.value}",
    )


def _mode_evidence(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
) -> Evidence:
    """Build the one mode-level record for a parsed responder state."""
    if probe_result.failure_category is not None:
        observation = ObservationType.NOT_TESTABLE
    elif response.status is IKEParseStatus.NO_RESPONSE:
        observation = ObservationType.NO_RESPONSE
    else:
        observation = ObservationType.OBSERVED
    probe = _probe_fields(
        response,
        source=source,
        probe_result=probe_result,
        nat_t=nat_t,
        state=_probe_state(response, probe_result),
    )
    protocol_version = (
        response.protocol_version if response.status is IKEParseStatus.RESPONDED else None
    )
    return Evidence(
        id=new_id("ev"),
        asset_id=asset_id,
        evidence_type=f"ike.mode.{response.status.value}",
        observation_type=observation,
        source=source,
        protocol="ike",
        protocol_version=protocol_version,
        confidence=Confidence.HIGH if observation is ObservationType.OBSERVED else Confidence.LOW,
        probe_result=probe_result,
        failure_category=probe_result.failure_category,
        ike_exchange_mode=probe.ike_exchange_mode,
        transport=probe.transport,
        probe_state=probe.probe_state,
        attempt_number=probe.attempt_number,
        return_code=probe.return_code,
        duration_ms=probe.duration_ms,
        probe_identity=probe.probe_identity,
        notes=(
            f"exchange_mode={response.mode.value}",
            f"transport={'nat_t' if nat_t else 'udp'}",
        ),
    )


def _reported_transforms(
    response: ParsedIKEResponse,
) -> tuple[tuple[str, int | None, str], ...]:
    """Keep the group number only for a reported DH transform."""
    return (
        *(("ike.cipher", None, name) for name in response.encryption),
        *(("ike.prf", None, name) for name in response.prf),
        *(("ike.integrity", None, name) for name in response.integrity),
        *(("ike.dh_group", number, name) for number, name in response.dh_groups),
    )


def _algorithm_evidence(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
) -> list[Evidence]:
    """Distinguish the selected Phase 1 tuple from generic proposal inventory."""
    probe = _probe_fields(
        response,
        source=source,
        probe_result=probe_result,
        nat_t=nat_t,
        state=_probe_state(response, probe_result),
    )
    selected = probe.probe_state is IkeProbeState.NEGOTIATED
    return [
        Evidence(
            id=new_id("ev"),
            asset_id=asset_id,
            evidence_type=evidence_type,
            observation_type=ObservationType.NEGOTIATED if selected else ObservationType.OFFERED,
            source=source,
            protocol="ike",
            protocol_version=response.protocol_version,
            algorithm=name,
            negotiated_group=name if selected and group_id is not None else None,
            confidence=Confidence.MEDIUM if selected else Confidence.LOW,
            ike_group_id=group_id,
            nist_quantum_security_level=transport_nist_level(
                name, evidence_type.removeprefix("ike.")
            ),
            key_bits=modp_group_bits(name) if group_id is not None else None,
            ike_exchange_mode=probe.ike_exchange_mode,
            transport=probe.transport,
            probe_state=probe.probe_state,
            attempt_number=probe.attempt_number,
            return_code=probe.return_code,
            duration_ms=probe.duration_ms,
            probe_identity=probe.probe_identity,
            notes=(
                "Main Mode policy selection before authentication"
                if selected
                else "tool-reported transform identifier",
                f"exchange_mode={response.mode.value}",
                f"transport={'nat_t' if nat_t else 'udp'}",
            ),
        )
        for evidence_type, group_id, name in _reported_transforms(response)
    ]


def _notify_evidence(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
) -> Evidence:
    """Build an explicit rejection record whose name survives serialization."""
    probe = _probe_fields(
        response,
        source=source,
        probe_result=probe_result,
        nat_t=nat_t,
        state=IkeProbeState.FAILED,
    )
    return Evidence(
        id=new_id("ev"),
        asset_id=asset_id,
        evidence_type="ike.notify",
        observation_type=ObservationType.OBSERVED,
        source=source,
        protocol="ike",
        # A NOTIFY rejects the probe proposal; the attempted mode is not a
        # negotiated protocol version and must not be projected as one.
        protocol_version=None,
        algorithm=response.responder_notify,
        confidence=Confidence.HIGH,
        ike_exchange_mode=probe.ike_exchange_mode,
        transport=probe.transport,
        probe_state=probe.probe_state,
        attempt_number=probe.attempt_number,
        return_code=probe.return_code,
        duration_ms=probe.duration_ms,
        probe_identity=probe.probe_identity,
        notes=(
            f"exchange_mode={response.mode.value}",
            f"transport={'nat_t' if nat_t else 'udp'}",
        ),
    )


def _exposure_record(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
    evidence_type: str,
    notes: tuple[str, ...],
) -> Evidence:
    probe = _probe_fields(
        response,
        source=source,
        probe_result=probe_result,
        nat_t=nat_t,
        state=_probe_state(response, probe_result),
    )
    return Evidence(
        id=new_id("ev"),
        asset_id=asset_id,
        evidence_type=evidence_type,
        observation_type=ObservationType.OBSERVED,
        source=source,
        protocol="ike",
        protocol_version="IKEv1",
        confidence=Confidence.LOW,
        ike_exchange_mode=probe.ike_exchange_mode,
        transport=probe.transport,
        probe_state=probe.probe_state,
        attempt_number=probe.attempt_number,
        return_code=probe.return_code,
        duration_ms=probe.duration_ms,
        probe_identity=probe.probe_identity,
        notes=notes,
    )


def _exposure_evidence(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
    psk_hash_exposed: bool,
) -> list[Evidence]:
    """Emit exposure facts without retaining identity or HASH_R material."""
    transport = f"transport={'nat_t' if nat_t else 'udp'}"
    mode = f"exchange_mode={response.mode.value}"
    records: list[Evidence] = []
    if response.identity_exposed:
        records.append(
            _exposure_record(
                response,
                asset_id=asset_id,
                source=source,
                probe_result=probe_result,
                nat_t=nat_t,
                evidence_type="ike.identity_exposed",
                notes=(
                    "key exchange, nonce, and identity payloads observed before authentication",
                    mode,
                    transport,
                ),
            )
        )
    if psk_hash_exposed:
        records.append(
            _exposure_record(
                response,
                asset_id=asset_id,
                source=source,
                probe_result=probe_result,
                nat_t=nat_t,
                evidence_type="ike.psk_hash_exposed",
                notes=(
                    "offline PSK-cracking parameters observed; values omitted",
                    mode,
                    transport,
                ),
            )
        )
    return records


def response_evidence(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
    psk_hash_exposed: bool = False,
) -> list[Evidence]:
    """Project one parsed response onto the canonical Evidence model."""
    records = [
        _mode_evidence(
            response,
            asset_id=asset_id,
            source=source,
            probe_result=probe_result,
            nat_t=nat_t,
        )
    ]
    if response.status is IKEParseStatus.REJECTED and response.responder_notify:
        records.append(
            _notify_evidence(
                response,
                asset_id=asset_id,
                source=source,
                probe_result=probe_result,
                nat_t=nat_t,
            )
        )
    if response.status is not IKEParseStatus.RESPONDED:
        return records
    records.extend(
        _algorithm_evidence(
            response,
            asset_id=asset_id,
            source=source,
            probe_result=probe_result,
            nat_t=nat_t,
        )
    )
    records.extend(
        _exposure_evidence(
            response,
            asset_id=asset_id,
            source=source,
            probe_result=probe_result,
            nat_t=nat_t,
            psk_hash_exposed=psk_hash_exposed,
        )
    )
    return records
