# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Match IKE observations to the same rules in classification and scoring."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog import ComponentRole, CryptoPrimitive, Protocol
from qureddy.core.crypto_catalog.builtin import IKEV2_KE, builtin_catalog
from qureddy.core.vocabulary import IkeProbeState, ObservationType

if TYPE_CHECKING:
    from qureddy.core.crypto_catalog import AlgorithmSpec
    from qureddy.core.models import Evidence


_PROHIBITED_ALGORITHMS = frozenset(
    {
        "DES",
        "ENCR_DES",
        "MD5",
        "NULL",
        "ENCR_NULL",
        "HMAC_MD5",
        "HMAC_MD5_96",
        "PRF_HMAC_MD5",
        "AUTH_HMAC_MD5_96",
        "AUTH_DES_MAC",
        "AUTH_KPDK_MD5",
    }
)
_LEGACY_ALGORITHMS = frozenset({"3DES", "ENCR_3DES"})
PROHIBITED_DH_GROUPS = frozenset({1, 22})
DISCOURAGED_DH_GROUPS = frozenset({2, 5, 23, 24})

REJECTION = "ike.proposal.rejected"
GENERIC = "ike.notification"
COOKIE = "ike.cookie.challenge"
KEY_MISMATCH = "ike.key_exchange.mismatch"
NOTIFICATION_RULES = frozenset({REJECTION, COOKIE, KEY_MISMATCH, GENERIC})

_IKEV2_TRANSFORM_FIELDS = {
    "ike.cipher": "encr",
    "ike.prf": "prf",
    "ike.integrity": "integ",
    "ike.dh_group": "ke",
    "ike.addke.selected": "addke",
}


def ikev2_transform_field(row: Evidence) -> str | None:
    """Limit IKEv2 assignments to reported transforms on positive observations."""
    if (
        row.protocol != "ike"
        or row.protocol_version not in {"IKEv2", "2.0"}
        or row.observation_type
        not in {ObservationType.NEGOTIATED, ObservationType.OBSERVED, ObservationType.OFFERED}
        or not row.algorithm
    ):
        return None
    return _IKEV2_TRANSFORM_FIELDS.get(row.evidence_type)


def _sized_aes(name: str) -> AlgorithmSpec | None:
    """Resolve AES_GCM_16_256 through ENCR_AES_GCM_16 and a NIST key size."""
    stem, _, bits = name.removeprefix("ENCR_").rpartition("_")
    if not stem.startswith("AES_") or not bits.isdecimal():
        return None
    parts = builtin_catalog().resolve_components(
        Protocol.IKE, "iana-ikev2.encr-name", f"ENCR_{stem}"
    )
    if len(parts) != 1 or parts[0][0] is not ComponentRole.CONFIDENTIALITY:
        return None
    return _aes_variant(parts[0][1], bits)


def _aes_variant(family: AlgorithmSpec, bits: str) -> AlgorithmSpec | None:
    """A sized name must cite its own family and the requested bit count."""
    if not family.name.startswith("AES-") or not family.nist_ref:
        return None
    mode = family.name.removeprefix("AES-")
    sized = builtin_catalog().resolve_algorithm("standard-name", f"AES-{bits}-{mode}")
    if (
        sized
        and sized.nist_ref
        and sized.nist_ref.record_id == family.nist_ref.record_id
        and str(sized.nist_ref.parameters.key_bits) == bits
    ):
        return sized
    return None


def ikev2_named_transform(row: Evidence) -> tuple[ComponentRole, AlgorithmSpec] | None:
    """Keep transform families, explicit key sizes and truncated MACs distinct."""
    field = ikev2_transform_field(row)
    if field in {None, "ke", "addke"} or not row.algorithm:
        return None
    parts = builtin_catalog().resolve_components(
        Protocol.IKE, f"iana-ikev2.{field}-name", row.algorithm
    )
    if parts:
        return parts[0] if len(parts) == 1 else None
    if row.evidence_type != "ike.cipher":
        return None
    return _sized_cipher(row.algorithm, row.key_bits)


def _sized_cipher(name: str, bits: int | None) -> tuple[ComponentRole, AlgorithmSpec] | None:
    """An explicit size in the observation must agree with the catalog variant."""
    sized = _sized_aes(name)
    if not sized or not sized.nist_ref or bits not in (None, sized.nist_ref.parameters.key_bits):
        return None
    return ComponentRole.CONFIDENTIALITY, sized


def ikev2_transform_oid(part: tuple[str, AlgorithmSpec] | None) -> str | None:
    """A MAC's OID alone cannot identify a truncated integrity transform."""
    if part and part[0] in {ComponentRole.PRF, ComponentRole.CONFIDENTIALITY}:
        return part[1].oid
    return None


def notification_rule(mode: str | None, label: str | None, code: int | None) -> str:
    """Require consistent IANA identifiers. IKEv1 and IKEv2 share notification 14."""
    name = (label or "").upper().replace("-", "_")
    if name == "NO_PROPOSAL_CHOSEN" and code in (None, 14):
        return REJECTION
    if mode != "ikev2":
        return GENERIC
    return _v2_notification(name, code)


def _v2_notification(name: str, code: int | None) -> str:
    if name == "COOKIE" and code in (None, 16390):
        return COOKIE
    if name == "INVALID_KE_PAYLOAD" and code in (None, 17):
        return KEY_MISMATCH
    return GENERIC


def ike_attempt(row: Evidence) -> tuple[object, ...]:
    """A transform belongs to one reply from the same peer on the same attempt."""
    return (
        row.asset_id,
        row.source,
        row.protocol,
        row.protocol_version,
        row.ike_exchange_mode,
        row.transport,
        row.attempt_number,
        row.probe_identity,
        row.probe_state,
        row.return_code,
    )


def observed_ike(row: Evidence) -> bool:
    """A failed collection cannot establish a peer response."""
    return (
        row.protocol == "ike"
        and row.observation_type is ObservationType.OBSERVED
        and row.failure_category is None
        and row.return_code in (None, 0)
    )


def recorded_notification(row: Evidence) -> str | None:
    """Keep the notification tied to its exchange."""
    if row.evidence_type != "ike.notify" or not observed_ike(row):
        return None
    return notification_rule(row.ike_exchange_mode, row.algorithm, row.ike_notify_code)


def _algorithm_name(record: Evidence) -> str:
    """Normalize cipher key lengths while preserving integrity name suffixes."""
    name = record.algorithm or ""
    if record.evidence_type != "ike.cipher":
        return name
    stem, separator, suffix = name.rpartition("_")
    return stem if separator and suffix.isdigit() else name


def weak_ike_transform(row: Evidence) -> str | None:
    """Use the same transform vocabulary for findings and exposure factors."""
    if row.evidence_type == "ike.dh_group":
        if row.ike_group_id in PROHIBITED_DH_GROUPS | DISCOURAGED_DH_GROUPS:
            return "ike.dh.weak"
    elif row.evidence_type in {"ike.cipher", "ike.prf", "ike.integrity"}:
        name = _algorithm_name(row).upper()
        if name in _PROHIBITED_ALGORITHMS:
            return "ike.transport.prohibited"
        if name in _LEGACY_ALGORITHMS:
            return "ike.transport.legacy_3des"
    return None


def reported_ml_kem(record: Evidence) -> str | None:
    """Only IKEv2 reports use this namespace. The finding describes a standalone ML-KEM ID."""
    if record.protocol_version != "IKEv2" or record.ike_group_id is None:
        return None
    parts = builtin_catalog().resolve_components(Protocol.IKE, IKEV2_KE, str(record.ike_group_id))
    if len(parts) != 1:
        return None
    role, algorithm = parts[0]
    if (
        role is ComponentRole.POST_QUANTUM_COMPONENT
        and algorithm.facts.primitive is CryptoPrimitive.KEM
        and algorithm.id.startswith("ml-kem-")
    ):
        return algorithm.name
    return None


def _selected_group(row: Evidence) -> bool:
    """An offered transform or failed attempt cannot prove key establishment."""
    return (
        row.protocol == "ike"
        and row.failure_category is None
        and row.return_code in (None, 0)
        and row.probe_state in (None, IkeProbeState.NEGOTIATED)
        and row.observation_type in (ObservationType.NEGOTIATED, ObservationType.OBSERVED)
        and bool(row.negotiated_group)
    )


def _includes_additional_exchange(row: Evidence) -> bool:
    """Both native records and stored proposals can carry an extra exchange."""
    if row.evidence_type == "ike.addke.selected":
        return True
    session = row.ike_session or row.ike_installed
    return bool(
        session and any(t.startswith(("KE", "ML_KEM")) for t in session.ike_proposal.split("/"))
    )


def _attempt_groups(evidence: list[Evidence]) -> dict[tuple[object, ...], set[int | None]]:
    """A second input to the same exchange changes the scope of standalone rules."""
    groups: dict[tuple[object, ...], set[int | None]] = defaultdict(set)
    for row in evidence:
        key = ike_attempt(row)
        if row.evidence_type == "ike.dh_group":
            groups[key].add(row.ike_group_id)
        if _includes_additional_exchange(row):
            groups[key].add(None)
    return groups


def _additional_selections(primary: list[Evidence], evidence: list[Evidence]) -> list[Evidence]:
    """Cite the selected additional groups alongside their primary selections."""
    attempts = {ike_attempt(row) for row in primary}
    return [
        row
        for row in evidence
        if row.evidence_type == "ike.addke.selected" and ike_attempt(row) in attempts
    ]


def split_classical_groups(
    records: list[Evidence], evidence: list[Evidence]
) -> tuple[dict[tuple[str | None, int], list[Evidence]], list[Evidence], list[Evidence]]:
    """Keep observed offers and multi-input proposals out of standalone findings."""
    groups = _attempt_groups(evidence)
    selected: dict[tuple[str | None, int], list[Evidence]] = defaultdict(list)
    reported: list[Evidence] = []
    multiple: list[Evidence] = []
    for row in records:
        if row.ike_group_id is None:
            continue
        if not _selected_group(row):
            reported.append(row)
        elif len(groups[ike_attempt(row)]) > 1:
            multiple.append(row)
        else:
            selected[row.protocol_version, row.ike_group_id].append(row)
    if multiple:
        multiple.extend(_additional_selections(multiple, evidence))
    return selected, reported, multiple
