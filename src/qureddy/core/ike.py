# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Match IKE observations to the same rules in classification and scoring."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.vocabulary import ObservationType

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
