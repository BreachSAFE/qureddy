# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved mail → one eligible signature and exchange per context → scoped assessment."""

from __future__ import annotations

import operator
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from qureddy.core import email_policy_score as grading
from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DMARCAlternatives  # noqa: TC001 -- Pydantic field
from qureddy.core.email_provider_score import (
    has_receiver_result,
    provider_factors,
    receiver_factors,
)
from qureddy.core.email_scope import (
    delivery_groups,
    linked_email_evidence,
    primary_delivery,
    signing_state,
)
from qureddy.core.email_signing_score import declared_factors, mime_factors, signature_factors
from qureddy.core.email_transport import transport_alerts, transport_factors
from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    RATING_A_PLUS_MIN,
    RATING_C_MIN,
    QuRating,
    bounded_score,
    factor_total,
    rating_from_score,
)
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.email_policy import DeliveryContext
    from qureddy.core.models import Evidence, Finding, ScanResult

type EmailScope = Literal["message", "transport", "delivery", "provider", "policy"]
_TLS = {ScoreCategory.PQ_KEX, ScoreCategory.PROTOCOL, ScoreCategory.CIPHER}
_MESSAGE = {ScoreCategory.SIGNATURE, ScoreCategory.DKIM}
SIGNATURE_MAX = 60
DKIM_COVERAGE_MAX = 30
MESSAGE_MAX = SIGNATURE_MAX + DKIM_COVERAGE_MAX
_ADVERSE_HOPS = {"plaintext", "starttls_failed", "starttls_unavailable"}


class EmailScore(BaseModel):
    """One saved subject. Missing measurements cannot assign a failing letter grade."""

    model_config = ConfigDict(frozen=True)
    method: Literal["email-v2", "email-policy-v3"]
    scope: EmailScope
    factors: list[ScoreFactor]
    policy_gaps: tuple[grading.PolicyGap, ...] = Field(default=(), exclude_if=operator.not_)
    dmarc_alternatives: DMARCAlternatives | None = Field(default=None, exclude_if=operator.is_none)
    transport: str
    transport_issues: tuple[str, ...]
    peer_validation: str
    dkim: tuple[str, ...]
    signature_methods: tuple[str, ...]
    signature_policies: tuple[str, ...]
    # A receipt only reports peer validation. Neither signature follows from that claim.
    certificate_signature: Literal["unreported"] = "unreported"
    handshake_signature: Literal["unreported"] = "unreported"

    def _points(self, categories: set[ScoreCategory]) -> int | None:
        points = [f.points for f in self.factors if f.category in categories]
        return sum(points) if points else None

    def takes_precedence(self) -> bool:
        """A failed peer check remains conclusive even without a numeric delivery grade."""
        return self.peer_validation == "fail" or (self.scope != "policy" and self.score is not None)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def smtp_tls_points(self) -> int | None:
        """Partial negotiations keep their evidence but cannot establish a TLS total."""
        if not _TLS.issubset({f.category for f in self.factors}):
            return None
        return self._points(_TLS)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def signature_points(self) -> int | None:
        """Signing method and verification are independent of signed content coverage."""
        return self._points({ScoreCategory.SIGNATURE})

    @computed_field  # type: ignore[prop-decorator]
    @property
    def dkim_points(self) -> int | None:
        """Exact signer match and body coverage on the selected signature only."""
        points = self._points({ScoreCategory.DKIM})
        return 0 if points is None and self.signature_points is not None else points

    @computed_field  # type: ignore[prop-decorator]
    @property
    def peer_points(self) -> int | None:
        """Positive credit requires a reported certificate check for this SMTP peer."""
        return self._points({ScoreCategory.PEER})

    @property
    def message_points(self) -> int | None:
        """An explicit zero differs from a message without usable observations."""
        return self._points(_MESSAGE | {ScoreCategory.DECLARATION})

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int | None:
        """Normalize a message alone. Declarations cannot improve a transport grade."""
        if self.scope == "message":
            signed = self.message_points
            if signed is None:
                return None
            return QUSCORE_MIN + round((QUSCORE_MAX - QUSCORE_MIN) * signed / MESSAGE_MAX)
        return factor_total(self.factors) if self.factors else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int | None:
        """Reserve A+ for complete evidence. A failed peer cannot earn C or better."""
        if self.raw_score is None:
            return None
        failed = self.peer_validation == "fail" and self.scope in {"transport", "delivery"}
        ceiling = RATING_C_MIN if failed else RATING_A_PLUS_MIN
        return bounded_score(self.raw_score, ceiling - 1)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating | None:
        """An unresolved policy subtotal cannot establish a letter, even within one band."""
        score = self.score
        return None if score is None or self.policy_gaps else rating_from_score(score)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["limited", "adverse", "insufficient", "provisional"]:
        """Retain negative observations even if a different component earned credit."""
        if self.policy_gaps and self.provisional:
            return "provisional"
        if self.peer_validation == "fail" or self.transport in _ADVERSE_HOPS:
            return "adverse"
        if self._adverse_factor():
            return "adverse"
        if {"prohibited", "below_recommendation"}.intersection(self.signature_policies):
            return "adverse"
        if {"fail", "unsigned"}.intersection(self.dkim) or self.signature_points == 0:
            return "adverse"
        return "insufficient" if self.score is None else "limited"

    def _adverse_factor(self) -> bool:
        """Count unresolved transport failures and independent weak declarations."""
        if self.transport_issues:
            return True
        return any(
            f.category == ScoreCategory.DECLARATION and f.points == 0 for f in self.factors
        ) or (self.scope in {"policy", "provider"} and self.raw_score == QUSCORE_MIN)

    @property
    def limitation(self) -> str:
        """Describe this grade in isolation."""
        return self.limitation_for(None)

    def publisher_note(self) -> str:
        """Keep the publisher's subtotal and any uncertainty beside the other assessment."""
        grade = "ungraded"
        if self.score is not None:
            grade = f"{self.score} ({self.rating.value if self.rating else 'provisional'})"
        return f"DNS policy {grade} assessed separately."

    def limitation_for(self, policy: EmailScore | None, evidence: Sequence[Evidence] = ()) -> str:
        """Qualify a grade without denying a separate DNS assessment."""
        if self.scope == "policy":
            # A receipt and the publisher can earn the same score in one report.
            sources = {factor.source for factor in self.factors}
            linked = (row for row in evidence if row.id in sources)
            return self._limited(
                grading.policy_limitation(
                    self.policy_gaps, self.score, self.dmarc_alternatives, linked
                )
            )
        # Ungraded report cards display this explanation instead of the action.
        # A recorded peer failure is conclusive even without a numeric hop score.
        if self.score is None and self.peer_validation == "fail":
            companion = policy.publisher_note() if policy else "No domain grade."
            return f"SMTP peer check failed. No numeric {self.scope} grade. {companion}"
        if self.score is None:
            detail = "Insufficient measurements for a numeric grade."
        elif self.scope == "provider":
            return self._limited("Provider evidence only. No negotiated cryptography inferred.")
        elif self.scope == "message":
            detail = f"Message points {self.message_points}/{MESSAGE_MAX}. SMTP excluded."
            if self.provisional:
                detail += " Provisional, unverified algorithm declaration."
        elif self.smtp_tls_points is None:
            detail = "Partial transport evidence only. No complete TLS grade."
        elif self.raw_score != self.score:
            detail = f"Grade capped at {self.score} for incomplete or failed authentication."
        else:
            detail = "One SMTP connection." if self.scope == "transport" else "Saved evidence."
        if policy is not None and policy.score is not None:
            return f"{detail} DNS policy assessed separately."
        return f"{detail} No domain grade."

    def _limited(self, subject: str) -> str:
        """An aggregate or publication alone cannot earn the highest band."""
        return subject if self.raw_score == self.score else f"{subject} Capped at {self.score}."

    @property
    def provisional(self) -> bool:
        """Distinguish incomplete DNS grades and unverified signature declarations."""
        if self.policy_gaps:
            return self.score is not None
        return self._points({ScoreCategory.DECLARATION}) is not None

    def metadata(self) -> dict[str, str | int]:
        """Keep flat exports distinguishable when no numeric measurement exists."""
        fields: dict[str, str | int] = {
            "quscore_method": self.method,
            "quscore_scope": self.scope,
            "quscore_status": self.status,
            "quscore_transport": self.transport,
            "quscore_peer_validation": self.peer_validation,
            "quscore_dkim": ",".join(self.dkim),
        }
        if self.policy_gaps:
            fields["quscore_policy_gaps"] = ",".join(self.policy_gaps)
        for key in ("smtp_tls_points", "peer_points", "signature_points", "dkim_points"):
            if (points := getattr(self, key)) is not None:
                fields[f"quscore_{key}"] = points
        return fields


def _scope(
    context: DeliveryContext, hop: list[ScoreFactor], signing: list[ScoreFactor]
) -> EmailScope:
    if _TLS.issubset({f.category for f in hop}):
        return "delivery" if context.message_sha256 else "transport"
    if context.message_sha256:
        if signing:
            return "message"
        if has_receiver_result(context):
            return "provider"
        if not context.transport or context.dkim_examination == "signed":
            return "message"
    return "transport" if context.transport else "policy"


def _components(
    row: Evidence,
    context: DeliveryContext,
    scope: EmailScope,
    hop: list[ScoreFactor],
    signing: list[ScoreFactor],
    signatures: tuple[Evidence, ...],
) -> tuple[list[ScoreFactor], tuple[grading.PolicyGap, ...], DMARCAlternatives | None]:
    """Only signature verification, never a declaration, can add to a delivery."""
    if scope == "message":
        return [*(signing or declared_factors(signatures)), *mime_factors(row, context)], (), None
    if scope == "provider":
        return receiver_factors(row, context), (), None
    if scope == "policy":
        return grading.context_policy(row, context)
    return [*hop, *signing], (), None


def _score_delivery(
    row: Evidence,
    context: DeliveryContext,
    signatures: tuple[Evidence, ...],
    assessments: Mapping[str, DKIMAssessment],
) -> EmailScore:
    """Retain an unsigned zero on this context without borrowing another message's pass."""
    session = context.transport
    hop = transport_factors(row, context)
    signing = signature_factors((row, *signatures), assessments)
    scope = _scope(context, hop, signing)
    factors, gaps, alternatives = _components(row, context, scope, hop, signing, signatures)
    claims = [ev.email for ev in signatures if isinstance(ev.email, DKIMSignature)]
    policies = {assessments[ev.id].policy for ev in signatures if ev.id in assessments}
    return EmailScore(
        method="email-policy-v3" if scope == "policy" else "email-v2",
        scope=scope,
        factors=factors,
        policy_gaps=gaps,
        dmarc_alternatives=alternatives,
        transport=session.outcome if session else "unreported",
        transport_issues=tuple(transport_alerts(session)),
        peer_validation=(session.certificate_validation or "unknown") if session else "unreported",
        dkim=signing_state(context, claims),
        signature_methods=tuple(sorted({sig.signature_algorithm for sig in claims})),
        signature_policies=tuple(sorted(policies)),
    )


def delivery_scores(
    evidence: Sequence[Evidence], assessments: Mapping[str, DKIMAssessment]
) -> dict[str, EmailScore]:
    """Index individual assessments by the canonical delivery context evidence ID."""
    scores: dict[str, EmailScore] = {}
    for row, context, signatures in delivery_groups(evidence):
        if row.id in scores:
            raise ValueError("duplicate delivery evidence ID")
        scores[row.id] = _score_delivery(row, context, signatures, assessments)
    return scores


def _standalone(scope: EmailScope, factors: list[ScoreFactor]) -> EmailScore:
    """Publication and provider measurements cannot earn delivery points."""
    return EmailScore(
        method="email-policy-v3" if scope == "policy" else "email-v2",
        scope=scope,
        factors=factors,
        transport="unreported",
        transport_issues=(),
        peer_validation="unreported",
        dkim=("unreported",),
        signature_methods=(),
        signature_policies=(),
    )


def publisher_score(evidence: Sequence[Evidence], findings: Sequence[Finding]) -> EmailScore | None:
    """Keep one domain-wide publisher assessment for DNS-only and mixed inputs."""
    if not any(row.dns for row in evidence):
        return None
    score = _standalone("policy", grading.policy_factors(evidence, findings))
    gaps, alternatives = grading.publisher_uncertainty(evidence, findings)
    return score.model_copy(update={"policy_gaps": gaps, "dmarc_alternatives": alternatives})


def score_email(
    evidence: Sequence[Evidence],
    assessments: Mapping[str, DKIMAssessment],
    findings: Sequence[Finding] = (),
) -> EmailScore:
    """Return the primary grade for a standalone observation group."""
    return email_scores(evidence, assessments, findings)[0]


def email_scores(
    evidence: Sequence[Evidence],
    assessments: Mapping[str, DKIMAssessment],
    findings: Sequence[Finding],
) -> tuple[EmailScore, EmailScore | None, dict[str, EmailScore]]:
    """Build the same primary, publisher and delivery grades on capture and replay."""
    scores = delivery_scores(evidence, assessments)
    publisher = publisher_score(evidence, findings)
    selected = primary_delivery(scores)
    delivery = selected[1] if selected else None
    primary = _select_primary(delivery, evidence, publisher)
    # A single delivery still needs an evidence key when DNS or provider data is primary.
    if len(scores) == 1 and primary is delivery:
        scores = {}
    return primary, None if publisher is primary else publisher, scores


def _select_primary(
    delivery: EmailScore | None, evidence: Sequence[Evidence], dns: EmailScore | None
) -> EmailScore:
    """Prefer a delivery, then measured provider facts, then published policy."""
    if delivery and delivery.takes_precedence():
        return delivery
    if rates := provider_factors(evidence):
        return _standalone("provider", rates)
    if dns and dns.score is not None:
        return dns
    if delivery:
        return delivery
    if any(isinstance(item.email, PostmasterReport) for item in evidence):
        return _standalone("provider", [])
    connection = any(row.evidence_type == "email.smtp.connection" for row in evidence)
    return dns or _standalone("transport" if connection else "policy", [])


def _delivery_for_asset(result: ScanResult, asset_id: str) -> EmailScore:
    """An absent batch index cannot authorize borrowing the report's grade (#1911)."""
    scores = result.summary.delivery_scores
    if not scores:
        # A single delivery can share its asset with Postmaster and DNS.
        scores = delivery_scores(result.evidence, result.dkim_by_evidence())
    for row in result.evidence:
        if row.asset_id == asset_id and row.id in scores:
            return scores[row.id]
    return score_email((), {})


def finding_score(result: ScanResult, finding: Finding) -> EmailScore:
    """Resolve only the linked scope, including policy or provider rows in mixed reports."""
    linked = linked_email_evidence(result, finding)
    primary = finding.primary_evidence(linked)
    if primary is None:
        return score_email((), {})
    # A signing key supports a message check without changing its assessment to policy.
    if primary.dns:
        return result.publisher_assessment() or score_email((), {})
    if isinstance(primary.email, PostmasterReport):
        return score_email(tuple(linked.values()), {})
    return _delivery_for_asset(result, finding.asset_id)
