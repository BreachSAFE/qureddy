# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline X.509 evidence + certificate findings → scoped assessment (#1448).

Issuer signatures and subject public keys are independent. An offline file has
no transport measurements, even if its issuer uses a post-quantum signature.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.evaluation import InterpretationDisplay, PostureAxes, PostureEvaluation
from qureddy.core.vocabulary import (
    AxisStatus,
    HygieneStatus,
    ObservationType,
    PqcSupport,
    Readiness,
    Severity,
)

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, Finding


def _observations(evidence: list[Evidence]) -> tuple[str, ...]:
    """Keep the issuer and subject paired on each successfully parsed certificate."""
    facts = []
    for item in evidence:
        if item.failure_category or item.observation_type is not ObservationType.OBSERVED:
            continue
        if cert := item.certificate_record:
            key = cert.public_key_algorithm or "unreported"
            facts.append(
                f"Issuer signature: {cert.signature_algorithm}. Subject public key: {key}."
            )
    return tuple(dict.fromkeys(facts))


def _hygiene(findings: list[Finding], authentication: AxisStatus) -> HygieneStatus:
    """Retain adverse findings without inferring healthy protocols from a parsed file."""
    if any(item.readiness is Readiness.CLASSICALLY_WEAK for item in findings):
        return HygieneStatus.WEAK
    if authentication is AxisStatus.CLASSICAL or any(f.severity != Severity.INFO for f in findings):
        return HygieneStatus.ACTION_NEEDED
    return HygieneStatus.UNKNOWN


def _evaluation(
    facts: tuple[str, ...], hygiene: HygieneStatus, auth: AxisStatus
) -> PostureEvaluation:
    """Describe the measured signing role without claiming chain or peer validation."""
    headline = "Certificate algorithms identified."
    action = "Review the issuer signature and subject key separately before deployment."
    if hygiene is HygieneStatus.WEAK:
        headline = "Certificate checks identified a weakness."
        action = "Review the certificate findings and replace affected certificates before use."
    elif hygiene is HygieneStatus.ACTION_NEEDED:
        headline = "Certificate findings require review."
        action = "Review the certificate findings and plan any required reissuance."
    elif not facts:
        headline = "Certificate details unavailable."
        action = "Check the certificate input and parsing diagnostics."
    protection = {
        AxisStatus.CLASSICAL: "A classical issuer signature was observed.",
        AxisStatus.PURE_PQ: "A post-quantum issuer signature was observed.",
    }.get(auth, "Issuer signature strength is unknown.")
    return PostureEvaluation(
        summary=headline,
        protection=protection,
        hndl_risk="An offline certificate cannot establish traffic confidentiality.",
        hardening="Certificate trust and protocol hygiene were not assessed.",
        recommended_action=action,
        observed_facts=facts,
    )


def certificate_posture(
    findings: list[Finding], evidence: list[Evidence], authentication: AxisStatus
) -> tuple[PostureAxes, HygieneStatus, InterpretationDisplay]:
    """Keep the shared issuer classification and mark transport axes inapplicable."""
    axes = PostureAxes(
        pqc_support=PqcSupport.UNKNOWN,
        key_exchange=AxisStatus.NOT_APPLICABLE,
        downgrade_resistance=AxisStatus.NOT_APPLICABLE,
        authentication=authentication,
        protocol_hygiene=AxisStatus.NOT_APPLICABLE,
    )
    hygiene = _hygiene(findings, authentication)
    evaluation = _evaluation(_observations(evidence), hygiene, authentication)
    display = InterpretationDisplay(
        overall_status=evaluation.summary,
        quantum_protection=evaluation.protection,
        future_quantum_risk=evaluation.hndl_risk,
        current_hygiene=evaluation.hardening,
        evaluation=evaluation,
    )
    return axes, hygiene, display
