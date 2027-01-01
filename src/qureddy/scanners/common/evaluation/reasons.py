# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Findings and evidence -> semantic signals -> stable posture reason codes."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from qureddy.core.ike import REJECTION, observed_ike, recorded_notification
from qureddy.core.vocabulary import (
    WALLET_SIGNATURE_EVIDENCE,
    IkeExchangeMode,
    IkeProbeState,
    Readiness,
)
from qureddy.scanners.common.evaluation.facts import (
    derive_signals,
    negotiated_group,
    tls13_not_offered,
)

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, FailureCategory, Finding
    from qureddy.scanners.common.evaluation.facts import PostureSignals


def _all_ike_proposals_rejected(evidence: list[Evidence]) -> bool:
    """Pair each rejected mode with its own notification, including fallback attempts."""
    rows = [r for r in evidence if r.evidence_type.startswith(("ike.mode.", "ike.notify"))]
    if len({r.asset_id for r in rows}) != 1 or not all(_is_ike_rejection(r) for r in rows):
        return False
    if {r.ike_exchange_mode for r in rows} != set(IkeExchangeMode):
        return False
    return _matching_attempts(rows)


def _matching_attempts(rows: list[Evidence]) -> bool:
    modes = Counter(_attempt(r) for r in rows if r.evidence_type == "ike.mode.rejected")
    replies = Counter(_attempt(r) for r in rows if r.evidence_type == "ike.notify")
    return modes == replies and all(count == 1 for count in modes.values())


def _attempt(row: Evidence) -> tuple[str | None, str | None, int | None]:
    """A response on a different transport cannot explain a silent attempt."""
    return row.ike_exchange_mode, row.transport, row.attempt_number


def _is_ike_rejection(row: Evidence) -> bool:
    if not observed_ike(row) or row.probe_state is not IkeProbeState.FAILED or row.return_code != 0:
        return False
    return row.evidence_type == "ike.mode.rejected" or recorded_notification(row) == REJECTION


def _classical_reason(rules: set[str], evidence: list[Evidence]) -> str:
    """A classical offer alone cannot establish selection."""
    if rules.isdisjoint({"ike.kex.classical", "ike.kex.nist", "ike.kex.reported"}):
        return "classical_kex_negotiated"
    return (
        "ike_classical_kex_selected" if negotiated_group(evidence) else "ike_classical_kex_offered"
    )


def _observation_codes(
    signals: PostureSignals, evidence: list[Evidence], rules: set[str]
) -> list[str]:
    """Emit positive observations first to preserve report ordering."""
    candidates = (
        (signals.hybrid, "hybrid_pqc_observed"),
        (signals.pure_pq, "pure_pq_observed"),
        (tls13_not_offered(evidence), "tls13_not_offered"),
        (
            signals.hybrid_failed and not any((signals.hybrid, signals.pure_pq)),
            "hybrid_probe_failed",
        ),
        (signals.classical_kex, _classical_reason(rules, evidence)),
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
    return [code for present, code in candidates if present]


def reason_codes(
    findings: list[Finding],
    evidence: list[Evidence],
    failure_category: FailureCategory | None,
    *,
    signals: PostureSignals | None = None,
) -> tuple[str, ...]:
    """Return deterministic machine-readable reasons for the posture result."""
    signals = signals or derive_signals(findings, evidence)
    rules = {f.rule_id for f in findings}
    codes = _observation_codes(signals, evidence, rules)
    if failure_category is not None:
        codes.append(failure_category.value)
    elif "ike.proposal.rejected" in rules and _all_ike_proposals_rejected(evidence):
        codes.append("ike_all_proposals_rejected")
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
