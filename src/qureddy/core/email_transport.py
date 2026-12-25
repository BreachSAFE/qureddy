# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SMTP receipt → observed TLS policy exceptions, independent of the message grade."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core._quscore_tables import LEGACY_PENALTIES_NEGOTIATED
from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.email_scope import has_bound_negotiation
from qureddy.core.quscore_factors import (
    ScoreCategory,
    ScoreFactor,
    negotiated_factors,
    parameter_factors,
)
from qureddy.core.tls_kex_policy import tls12_key_exchange_policy

if TYPE_CHECKING:
    from qureddy.core.email_policy import DeliveryContext, MailSession
    from qureddy.core.models import Evidence


def transport_alerts(session: MailSession | None) -> dict[str, str]:
    """Apply TLS 1.2 selection rules only to a recorded TLS 1.2 negotiation."""
    alerts: dict[str, str] = {}
    if not session or not session.has_negotiation:
        return alerts
    if _deprecated(session.tls):
        alerts["deprecated_protocol_observed"] = f"Obsolete SMTP version {session.tls}."
    suite = session.cipher or ""
    if weak_cipher_family(suite):
        alerts["weak_classical_algorithm_observed"] = "Weak cipher on the recorded SMTP hop."
    alerts.update(_exchange_alerts(session.tls, suite))
    return alerts


def _deprecated(version: str | None) -> bool:
    """Include the explicit TLS 1.0 spelling accepted in saved receipts."""
    return version in LEGACY_PENALTIES_NEGOTIATED or version == "TLSv1.0"


def _exchange_alerts(version: str | None, suite: str) -> dict[str, str]:
    """RFC 10015 §§2-4 distinguish prohibited selections from discouraged static ECDH."""
    alerts: dict[str, str] = {}
    if version == "TLSv1.2" and (policy := tls12_key_exchange_policy(suite)):
        alerts[policy.reason_code] = (
            f"{policy.rfc_section}. TLS 1.2 {policy.construction} {policy.requirement}."
        )
    return alerts


def partial_transport(row: Evidence, session: MailSession | None) -> list[ScoreFactor]:
    """Use only reported components. Never rescue a contradictory TLS projection."""
    if not session or session.has_negotiation or row.evidence_type != "email.delivery":
        return []
    outcome = session.outcome
    if outcome in {"starttls_unavailable", "starttls_failed", "plaintext"}:
        return [
            ScoreFactor(
                category=ScoreCategory.TRANSPORT,
                factor=f"SMTP · {outcome}",
                points=0,
                source=row.id,
            )
        ]
    return list(parameter_factors(row.id, session.tls, session.cipher, session.group))


def transport_factors(row: Evidence, context: DeliveryContext) -> list[ScoreFactor]:
    """An actual TLS check can identify the peer without identifying its key algorithm."""
    if not has_bound_negotiation(row):
        return partial_transport(row, context.transport)
    session = context.transport
    factors = list(negotiated_factors(row))
    if session and session.certificate_validation in {"pass", "fail"} and factors:
        result = session.certificate_validation
        factors.append(
            ScoreFactor(
                category=ScoreCategory.PEER,
                factor=f"SMTP peer certificate validation {result}",
                points=30 if result == "pass" else 0,
                source=row.id,
            )
        )
    return factors
