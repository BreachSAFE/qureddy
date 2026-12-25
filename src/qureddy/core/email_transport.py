# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SMTP receipt → observed TLS policy exceptions, independent of the message grade."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core._quscore_tables import LEGACY_PENALTIES_NEGOTIATED
from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.tls_kex_policy import tls12_key_exchange_policy

if TYPE_CHECKING:
    from qureddy.core.email_policy import MailSession


def transport_alerts(session: MailSession | None) -> dict[str, str]:
    """Apply TLS 1.2 selection rules only to a recorded TLS 1.2 negotiation."""
    alerts: dict[str, str] = {}
    if not session or not session.has_negotiation:
        return alerts
    if session.tls in LEGACY_PENALTIES_NEGOTIATED or session.tls == "TLSv1.0":
        alerts["deprecated_protocol_observed"] = f"Obsolete SMTP version {session.tls}."
    suite = session.cipher or ""
    if weak_cipher_family(suite):
        alerts["weak_classical_algorithm_observed"] = "Weak cipher on the recorded SMTP hop."
    alerts.update(_exchange_alerts(session.tls, suite))
    return alerts


def _exchange_alerts(version: str | None, suite: str) -> dict[str, str]:
    """RFC 10015 §§2-4 distinguish prohibited selections from discouraged static ECDH."""
    alerts: dict[str, str] = {}
    if version == "TLSv1.2" and (policy := tls12_key_exchange_policy(suite)):
        alerts[policy.reason_code] = (
            f"{policy.rfc_section}. TLS 1.2 {policy.construction} {policy.requirement}."
        )
    return alerts
