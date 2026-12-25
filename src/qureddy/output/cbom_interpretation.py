# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CycloneDX metadata for the structured posture interpretation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.email_score import EmailScore

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import ScanInterpretation, ScanSummary


def add_interpretation_properties(bom: Bom, summary: ScanSummary) -> None:
    """Mirror the CISO evaluation and machine axes into CBOM properties."""
    interpretation = summary.interpretation
    if interpretation is None:
        return
    action = interpretation.display.evaluation.recommended_action
    _project_fields(bom, interpretation, document_action(summary, action))


def document_reason(summary: ScanSummary) -> str:
    """Ungraded converter cards show only the reason. Preserve the action and any DNS subtotal."""
    reason = summary.quscore_reason or ""
    score, policy = summary.quscore, summary.policy_score
    if not isinstance(score, EmailScore) or score.rating or not summary.interpretation:
        return reason
    if policy and policy.policy_gaps:
        reason = f"{reason} {policy.limitation}"
    elif not score.policy_gaps:
        return reason
    return f"{reason} {summary.interpretation.recommended_action}"


def document_action(summary: ScanSummary, action: str) -> str:
    """Keep a companion DNS assessment distinct from the main document grade."""
    score = summary.quscore
    if not isinstance(score, EmailScore) or score.score is None:
        return action
    if policy := summary.policy_score:
        grade = f"{policy.score} ({policy.rating.value})" if policy.rating else "ungraded"
        if policy.provisional:
            grade = f"{policy.score} (provisional)"
        subject = f"Provisional {score.scope}" if score.provisional else score.scope.capitalize()
        return f"{subject} grade. DNS policy {grade} assessed separately. {action}"
    if score.scope in {"policy", "provider"} or score.provisional:
        return f"{score.limitation} {action}"
    return f"Saved {score.scope} only. No domain grade. {action}"


def _project_fields(bom: Bom, interpretation: ScanInterpretation, action: str) -> None:
    """Keep the display qualifier separate from the underlying recommendation."""
    axes = interpretation.axes
    pairs = (
        ("qureddy:scan.effective_readiness", interpretation.effective.value),
        ("qureddy:scan.headline", interpretation.headline),
        ("qureddy:scan.recommended_action", interpretation.recommended_action),
        ("qureddy:scan.display.overall_status", interpretation.display.overall_status),
        ("qureddy:scan.display.quantum_protection", interpretation.display.quantum_protection),
        ("qureddy:scan.display.future_quantum_risk", interpretation.display.future_quantum_risk),
        ("qureddy:scan.display.current_hygiene", interpretation.display.current_hygiene),
        ("qureddy:scan.display.evaluation", interpretation.display.evaluation.summary),
        ("qureddy:scan.display.evaluation.hndl_risk", interpretation.display.evaluation.hndl_risk),
        (
            "qureddy:scan.display.evaluation.protection",
            interpretation.display.evaluation.protection,
        ),
        ("qureddy:scan.display.evaluation.hardening", interpretation.display.evaluation.hardening),
        (
            "qureddy:scan.display.evaluation.recommended_action",
            action,
        ),
        ("qureddy:scan.hndl_exposure", interpretation.hndl_exposure.value),
        ("qureddy:scan.hygiene_status", interpretation.hygiene_status.value),
        ("qureddy:scan.pqc_support", axes.pqc_support.value),
        ("qureddy:scan.axis.key_exchange", axes.key_exchange.value),
        ("qureddy:scan.axis.downgrade_resistance", axes.downgrade_resistance.value),
        ("qureddy:scan.axis.authentication", axes.authentication.value),
        ("qureddy:scan.axis.protocol_hygiene", axes.protocol_hygiene.value),
        ("qureddy:scan.policy_id", interpretation.policy_id),
        ("qureddy:scan.policy_version", interpretation.policy_version),
    )
    for name, value in pairs:
        bom.metadata.properties.add(Property(name=name, value=value))
    _observations(bom, interpretation)


def _observations(bom: Bom, interpretation: ScanInterpretation) -> None:
    """Preserve optional evidence without adding empty observations."""
    if interpretation.reason_codes:
        bom.metadata.properties.add(
            Property(name="qureddy:scan.reason_codes", value=",".join(interpretation.reason_codes))
        )
    if interpretation.display.evaluation.observed_facts:
        bom.metadata.properties.add(
            Property(
                name="qureddy:scan.display.evaluation.observed_facts",
                value=" | ".join(interpretation.display.evaluation.observed_facts),
            )
        )
