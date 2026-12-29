# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Findings and evidence -> semantic signals -> stable posture reason codes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE, Readiness
from qureddy.scanners.common.evaluation.facts import (
    derive_signals,
    negotiated_group,
    tls13_not_offered,
)

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, FailureCategory, Finding
    from qureddy.scanners.common.evaluation.facts import PostureSignals


def reason_codes(
    findings: list[Finding],
    evidence: list[Evidence],
    failure_category: FailureCategory | None,
    *,
    signals: PostureSignals | None = None,
) -> tuple[str, ...]:
    """Return deterministic machine-readable reasons for the posture result."""
    signals = signals or derive_signals(findings, evidence)
    classical_reason = "classical_kex_negotiated"
    if any(f.rule_id == "ike.kex.classical" for f in findings):
        classical_reason = (
            "ike_classical_kex_selected"
            if negotiated_group(evidence)
            else "ike_classical_kex_offered"
        )
    candidates = (
        (signals.hybrid, "hybrid_pqc_observed"),
        (signals.pure_pq, "pure_pq_observed"),
        (tls13_not_offered(evidence), "tls13_not_offered"),
        (
            signals.hybrid_failed and not any((signals.hybrid, signals.pure_pq)),
            "hybrid_probe_failed",
        ),
        (signals.classical_kex, classical_reason),
        (signals.classical_certificate, "classical_certificate_signature"),
        (any(row.tls_name_matches is False for row in evidence), "tls_name_mismatch"),
        (any(row.tls_chain_error for row in evidence), "tls_chain_verification_failed"),
        (signals.legacy_protocol, "deprecated_protocol_observed"),
        (signals.weak_algorithm, "weak_classical_algorithm_observed"),
        (
            _has_wallet_signature(evidence, signals.account_without_key),
            "classical_wallet_signature_observed",
        ),
    )
    codes = [code for present, code in candidates if present]
    if failure_category is not None:
        codes.append(failure_category.value)
    # Informational rows (such as wallet address encoding) cannot negate a verdict.
    if not codes and _only_informational(findings):
        codes.append("not_applicable_observation")
    return tuple(dict.fromkeys(codes))


def _only_informational(findings: list[Finding]) -> bool:
    """Use the fallback only when every finding is explicitly inapplicable."""
    return bool(findings) and all(f.readiness is Readiness.NOT_APPLICABLE for f in findings)


def _has_wallet_signature(evidence: list[Evidence], account_without_key: bool) -> bool:
    """Return whether wallet signature evidence supports a classical result."""
    return not account_without_key and any(
        item.evidence_type == WALLET_SIGNATURE_EVIDENCE for item in evidence
    )
