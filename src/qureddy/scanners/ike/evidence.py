# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Parsed mode response -> probe state -> canonical observations and confidence."""

from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple

from qureddy.core.algorithm_profile import classify_key_exchange, modp_group_bits
from qureddy.core.ciphers import transport_nist_level
from qureddy.core.crypto_catalog.builtin import builtin_catalog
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
from qureddy.scanners.ike.selection import matches_offer
from qureddy.scanners.ike.types import IKEParseStatus

if TYPE_CHECKING:
    from qureddy.scanners.ike.parser import ParsedIKEResponse
    from qureddy.scanners.ike.strongswan import Session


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
    if probe_result.failure_category is not None or probe_result.return_code != 0:
        return IkeProbeState.NOT_TESTABLE
    if response.status is IKEParseStatus.RESPONDED:
        # A selected proposal precedes authentication in both versions.
        if response.protocol_version == "IKEv2" and response.selected_ikev2_group is not None:
            return IkeProbeState.NEGOTIATED
        return (
            IkeProbeState.NEGOTIATED
            if matches_offer(response.main_sa, probe_result)
            else IkeProbeState.OFFERED
        )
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

    @property
    def context_notes(self) -> tuple[str, str]:
        """Keep the note order and spelling aligned with the typed evidence fields."""
        return f"exchange_mode={self.ike_exchange_mode.value}", f"transport={self.transport.value}"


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
    if probe_result.failure_category is not None or probe_result.return_code != 0:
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
        ike_vendor_ids=response.vendor_ids,
        notes=(*probe.context_notes, *_vendor_notes(response.vendor_ids)),
    )


#: Vendor ID payloads describe the reply as a whole, so they belong to the mode record.
_VENDOR_NOTE = "vendor_id="


def _context_only(notes: tuple[str, ...]) -> tuple[str, ...]:
    """Give a transform row the probe context and leave the Vendor ID notes on the mode record.

    A transform row's identity hash covers its notes. Copying Vendor ID notes
    onto it would change the identity of every negotiated algorithm whenever the
    peer changes a Vendor ID, with the cryptography unchanged.
    """
    return tuple(note for note in notes if not note.startswith(_VENDOR_NOTE))


def _vendor_notes(values: tuple[str, ...]) -> tuple[str, ...]:
    """Report each Vendor ID payload and what the catalog's sources publish it for.

    RFC 7296 section 3.12. The peer chooses these bytes, so the note says what
    the value is published for and leaves the peer's product unstated.
    """
    catalog = builtin_catalog()
    notes = []
    for value in values:
        named = catalog.resolve_vendor_id(value)
        label = f" (published for {named.published_for})" if named else ""
        notes.append(f"{_VENDOR_NOTE}{value}{label}")
    return tuple(notes)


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


def _selection_note(mode: Evidence) -> str:
    if mode.ike_installed:
        return "Selected policy from the installed IKE security association"
    if mode.ike_session:
        return "IKE proposal selected in the recorded strongSwan session"
    if mode.probe_state is IkeProbeState.NEGOTIATED:
        if mode.protocol_version == "IKEv2":
            return "IKE_SA_INIT proposal selected before authentication"
        return "Main Mode policy selection before authentication"
    return "tool-reported transform identifier"


def _algorithm_evidence(response: ParsedIKEResponse, mode: Evidence) -> list[Evidence]:
    """Bind transforms to the mode record that supplied them."""
    return algorithm_evidence(mode, _reported_transforms(response))


def _group_primitive(name: str) -> str | None:
    """Use the same named group profile as the CBOM, even for an offered transform."""
    profile = classify_key_exchange(name)
    return profile.primitive if profile else None


def algorithm_evidence(
    mode: Evidence, transforms: tuple[tuple[str, int | None, str], ...]
) -> list[Evidence]:
    """Carry the provenance of a discovery reply, transcript or installed association."""
    selected = mode.probe_state is IkeProbeState.NEGOTIATED
    return [
        Evidence(
            id=new_id("ev"),
            asset_id=mode.asset_id,
            evidence_type=evidence_type,
            observation_type=ObservationType.NEGOTIATED if selected else ObservationType.OFFERED,
            source=mode.source,
            protocol="ike",
            protocol_version=mode.protocol_version,
            algorithm=name,
            negotiated_group=name if selected and group_id is not None else None,
            confidence=Confidence.MEDIUM if selected else Confidence.LOW,
            ike_group_id=group_id,
            primitive=_group_primitive(name) if group_id is not None else None,
            nist_quantum_security_level=transport_nist_level(
                name, evidence_type.removeprefix("ike.")
            ),
            key_bits=modp_group_bits(name) if group_id is not None else None,
            ike_exchange_mode=mode.ike_exchange_mode,
            transport=mode.transport,
            probe_state=mode.probe_state,
            attempt_number=mode.attempt_number,
            return_code=mode.return_code,
            duration_ms=mode.duration_ms,
            probe_identity=mode.probe_identity,
            notes=(_selection_note(mode), *_context_only(mode.notes)),
        )
        for evidence_type, group_id, name in transforms
    ]


def _notify_evidence(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
) -> Evidence:
    """Keep the notification separate from the protocol and algorithm inventory."""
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
        # A notification identifies the attempted exchange only.
        ike_notify_code=response.notify_code,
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
        notes=probe.context_notes,
    )


def _exposure_record(
    response: ParsedIKEResponse,
    *,
    asset_id: str,
    source: str,
    probe_result: ProbeResult,
    nat_t: bool,
    evidence_type: str,
    note: str,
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
        notes=(note, *probe.context_notes),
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
                note="key exchange, nonce, and identity payloads observed before authentication",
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
                note="offline PSK-cracking parameters observed; values omitted",
            )
        )
    return records


def session_evidence(session: Session, asset_id: str, number: int) -> list[Evidence]:
    """Represent one recorded session, keeping the ESP selection outside IKE transforms."""
    response = session.response
    transport = _transport(session.uses_4500)
    mode = Evidence(
        id=new_id("ev"),
        asset_id=asset_id,
        protocol="ike",
        source="strongSwan/swanctl",
        evidence_type="ike.mode.responded",
        observation_type=ObservationType.OBSERVED,
        protocol_version=response.protocol_version,
        confidence=Confidence.MEDIUM,
        ike_exchange_mode=IkeExchangeMode(response.mode.value),
        transport=transport,
        probe_state=IkeProbeState.NEGOTIATED,
        attempt_number=number,
        probe_identity=f"swanctl:{session.facts.log_sha256}",
        ike_session=session.facts,
        notes=(f"exchange_mode={response.mode.value}", f"transport={transport.value}"),
    )
    return [mode, *_algorithm_evidence(response, mode)]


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
    mode = _mode_evidence(
        response, asset_id=asset_id, source=source, probe_result=probe_result, nat_t=nat_t
    )
    records = [mode]
    if probe_result.failure_category is not None or probe_result.return_code != 0:
        return records
    if response.responder_notify and response.status in (
        IKEParseStatus.REJECTED,
        IKEParseStatus.NOTIFIED,
    ):
        records.append(
            _notify_evidence(
                response, asset_id=asset_id, source=source, probe_result=probe_result, nat_t=nat_t
            )
        )
    if response.status is not IKEParseStatus.RESPONDED:
        return records
    records.extend(_algorithm_evidence(response, mode))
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
