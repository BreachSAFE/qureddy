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
