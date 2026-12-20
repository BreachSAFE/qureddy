# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Stable reason-code derivation shared by protocol adapters."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE, Readiness
from qureddy.scanners.common.evaluation.facts import derive_signals, tls13_not_offered

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, FailureCategory, Finding
    from qureddy.scanners.common.evaluation.facts import PostureSignals


def reason_codes(
    findings: list[Finding], evidence: list[Evidence], failure_category: FailureCategory | None
) -> tuple[str, ...]:
    """Return deterministic machine-readable reasons for the posture result."""
    signals = derive_signals(findings, evidence)
    candidates = (
        (signals.hybrid, "hybrid_pqc_observed"),
        (signals.pure_pq, "pure_pq_observed"),
        (tls13_not_offered(evidence), "tls13_not_offered"),
        (
            signals.hybrid_failed and not any((signals.hybrid, signals.pure_pq)),
            "hybrid_probe_failed",
        ),
        (signals.classical_kex, "classical_kex_negotiated"),
        (signals.classical_certificate, "classical_certificate_signature"),
        (signals.legacy_protocol, "deprecated_protocol_observed"),
        (signals.weak_algorithm, "weak_classical_algorithm_observed"),
        (
            _has_wallet_signature(evidence, signals.account_without_key),
            "classical_wallet_signature_observed",
        ),
        (
            _has_not_applicable_finding(findings, signals),
            "not_applicable_observation",
        ),
    )
    codes = [code for present, code in candidates if present]
    if failure_category is not None:
        codes.append(failure_category.value)
    return tuple(dict.fromkeys(codes))


def _has_wallet_signature(evidence: list[Evidence], account_without_key: bool) -> bool:
    """Return whether wallet signature evidence supports a classical result."""
    return not account_without_key and any(
        item.evidence_type == WALLET_SIGNATURE_EVIDENCE for item in evidence
    )


def _has_not_applicable_finding(findings: list[Finding], signals: PostureSignals) -> bool:
    """Return whether an informational observation is the only posture signal."""
    has_posture_signal = any(
        (
            signals.hybrid,
            signals.pure_pq,
            signals.classical_kex,
            signals.weak_algorithm,
            signals.legacy_protocol,
            signals.protocol_action_needed,
        )
    )
    return not has_posture_signal and any(
        finding.readiness is Readiness.NOT_APPLICABLE for finding in findings
    )
