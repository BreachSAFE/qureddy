# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline X.509 evidence + certificate findings → scoped assessment (#1448).

Issuer signatures and subject public keys are independent. An offline file has
no transport measurements, even if its issuer uses a post-quantum signature.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.certificate_score import CertificateScore
from qureddy.core.evaluation import InterpretationDisplay, PostureAxes, PostureEvaluation
from qureddy.core.quscore import QuRating
from qureddy.core.rules import rule_text
from qureddy.core.vocabulary import (
    AxisStatus,
    HygieneStatus,
    ObservationType,
    PqcSupport,
    Readiness,
    Severity,
)

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence, Finding, ScanScore

_RULE = "tls.cert.observed"


def _observations(certificates: list[CertificateDetails]) -> tuple[str, ...]:
    """Keep the issuer and subject paired on each successfully parsed certificate."""
    facts = []
    for cert in certificates:
        key = cert.public_key_algorithm or "unreported"
        facts.append(f"Issuer signature: {cert.signature_algorithm}. Subject public key: {key}.")
    return tuple(dict.fromkeys(facts))


def _hygiene(findings: list[Finding], authentication: AxisStatus) -> HygieneStatus:
    """Retain adverse findings without inferring healthy protocols from a parsed file."""
    if any(item.readiness is Readiness.CLASSICALLY_WEAK for item in findings):
        return HygieneStatus.WEAK
    if authentication is AxisStatus.CLASSICAL or any(f.severity != Severity.INFO for f in findings):
        return HygieneStatus.ACTION_NEEDED
    return HygieneStatus.UNKNOWN


def _outcome(
    certificates: list[CertificateDetails], hygiene: HygieneStatus, score: ScanScore | None
) -> str:
    """Adverse findings take priority over a single certificate's grade."""
    if hygiene is HygieneStatus.WEAK:
        return "weak"
    if hygiene is HygieneStatus.ACTION_NEEDED:
        return "review"
    if not certificates:
        return "unavailable"
    if (
        len(certificates) == 1
        and isinstance(score, CertificateScore)
        and score.status == "assessed"
        and score.rating is QuRating.A_PLUS
    ):
        return "a_plus"
    return "inventory"


def _headline(outcome: str, certificates: list[CertificateDetails]) -> str:
    """Name the subject key and issuer signature independently when their algorithms differ."""
    if outcome != "a_plus":
        return rule_text(_RULE, "headline", outcome=outcome)
    cert = certificates[0]
    key = cert.public_key_algorithm or cert.public_key_oid
    if not key or not cert.signature_algorithm:
        return rule_text(_RULE, "headline", outcome="inventory")
    if key == cert.signature_algorithm:
        return rule_text(_RULE, "headline", outcome=outcome, algorithm=key)
    return rule_text(
        _RULE, "distinct_headline", outcome=outcome, key=key, signature=cert.signature_algorithm
    )


def _evaluation(
    evidence: list[Evidence],
    hygiene: HygieneStatus,
    auth: AxisStatus,
    score: ScanScore | None,
) -> PostureEvaluation:
    """Describe the measured signing role without claiming chain or peer validation."""
    certificates = [
        row.certificate
        for row in evidence
        if row.certificate
        and not row.failure_category
        and row.observation_type is ObservationType.OBSERVED
    ]
    outcome = _outcome(certificates, hygiene, score)
    protection = {
        AxisStatus.CLASSICAL: "A classical issuer signature was observed.",
        AxisStatus.PURE_PQ: "A post-quantum issuer signature was observed.",
    }.get(auth, "Issuer signature strength is unknown.")
    return PostureEvaluation(
        summary=_headline(outcome, certificates),
        protection=protection,
        hndl_risk="An offline certificate cannot establish traffic confidentiality.",
        hardening="Certificate trust and protocol hygiene were not assessed.",
        recommended_action=rule_text(_RULE, "action", outcome=outcome),
        observed_facts=_observations(certificates),
    )


def certificate_posture(
    findings: list[Finding],
    evidence: list[Evidence],
    authentication: AxisStatus,
    score: ScanScore | None = None,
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
    evaluation = _evaluation(evidence, hygiene, authentication, score)
    display = InterpretationDisplay(
        overall_status=evaluation.summary,
        quantum_protection=evaluation.protection,
        future_quantum_risk=evaluation.hndl_risk,
        current_hygiene=evaluation.hardening,
        evaluation=evaluation,
    )
    return axes, hygiene, display
