# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved mail → attributable points → one explicitly scoped assessment.

Project policy email-v1 (#1581). One measured exchange and one eligible signature
can contribute. No endpoint sweep, DNS trust, domain grade or provider bonus.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, computed_field

from qureddy.core.email import DKIMSignature
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_signing_score import signature_factors
from qureddy.core.email_transport import transport_alerts
from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    RATING_A_PLUS_MIN,
    RATING_C_MIN,
    QuRating,
    rating_from_score,
)
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor, negotiated_factors

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.models import Evidence

type EmailScope = Literal["message", "transport", "delivery", "provider", "policy"]
_TLS = {ScoreCategory.PQ_KEX, ScoreCategory.PROTOCOL, ScoreCategory.CIPHER}
_MESSAGE = {ScoreCategory.SIGNATURE, ScoreCategory.DKIM}
_MESSAGE_MAX = 90  # 60 method + 30 signed coverage. Classical methods can earn 20 of 60.
_ADVERSE_HOPS = {"plaintext", "starttls_failed", "starttls_unavailable"}


class EmailScore(BaseModel):
    """One saved subject. Missing measurements cannot assign a failing letter grade."""

    model_config = ConfigDict(frozen=True)
    method: Literal["email-v1"]
    scope: EmailScope
    factors: list[ScoreFactor]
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

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int | None:
        """Normalize only a message in isolation. Never count a missing SMTP hop as weak."""
        signed = self._points(_MESSAGE) or 0
        if self.smtp_tls_points is not None:
            return QUSCORE_MIN + self.smtp_tls_points + (self.peer_points or 0) + signed
        if signed > 0:
            return QUSCORE_MIN + round((QUSCORE_MAX - QUSCORE_MIN) * signed / _MESSAGE_MAX)
        return None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int | None:
        """Reserve A+ for complete evidence. A failed peer cannot earn C or better."""
        if self.raw_score is None:
            return None
        failed = self.peer_validation == "fail" and self.smtp_tls_points is not None
        ceiling = RATING_C_MIN if failed else RATING_A_PLUS_MIN
        return max(QUSCORE_MIN, min(ceiling - 1, self.raw_score))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating | None:
        """Map only numeric grades through the shared rating bands."""
        return None if self.score is None else rating_from_score(self.score)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["limited", "adverse", "insufficient"]:
        """Retain negative observations even if a different component earned credit."""
        if self.peer_validation == "fail" or self.transport in _ADVERSE_HOPS:
            return "adverse"
        if self.transport_issues:
            return "adverse"
        if {"prohibited", "below_recommendation"}.intersection(self.signature_policies):
            return "adverse"
        if {"fail", "unsigned"}.intersection(self.dkim) or self.signature_points == 0:
            return "adverse"
        return "insufficient" if self.score is None else "limited"

    @property
    def limitation(self) -> str:
        """Qualify the observed scope for every exporter, including an unavailable grade."""
        if self.score is None:
            detail = "Insufficient measurements for a numeric grade."
        elif self.scope == "message":
            detail = "Message points scaled from 90. SMTP excluded."
        elif self.raw_score != self.score:
            detail = f"Grade capped at {self.score} for incomplete or failed authentication."
        else:
            detail = "Saved evidence."
        return f"{detail} No domain grade."

    def scoped_action(self, action: str) -> str:
        """Document cards show the action beside the grade, without a separate scope label."""
        if self.score is None:
            return action
        return f"Saved {self.scope} only. No domain grade. {action}"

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
        for key in ("smtp_tls_points", "peer_points", "signature_points", "dkim_points"):
            if (points := getattr(self, key)) is not None:
                fields[f"quscore_{key}"] = points
        return fields


def _transport_factors(row: Evidence | None) -> list[ScoreFactor]:
    """An actual TLS check can identify the peer without identifying its key algorithm."""
    if row is None or not isinstance(row.email, DeliveryContext):
        return []
    session = row.email.transport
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


def _scope(
    context: DeliveryContext | None, hop: list[ScoreFactor], signing: list[ScoreFactor]
) -> EmailScope:
    if context is None:
        return "provider"
    if _TLS.issubset({f.category for f in hop}):
        return "delivery" if context.message_sha256 else "transport"
    if context.message_sha256 and (not context.transport or signing):
        return "message"
    if context.transport:
        return "transport"
    return "policy"


def _signing_state(context: DeliveryContext | None, claims: list[DKIMSignature]) -> tuple[str, ...]:
    if claims:
        return tuple(sorted({sig.verdict for sig in claims}))
    if context and context.message_sha256:
        return (context.dkim_examination,)
    return ("unreported",)


def _delivery(evidence: Sequence[Evidence]) -> tuple[Evidence | None, DeliveryContext | None]:
    """A provider or signature record cannot stand in for the delivery context."""
    for row in evidence:
        if isinstance(row.email, DeliveryContext):
            return row, row.email
    return None, None


def score_email(
    evidence: Sequence[Evidence], assessments: Mapping[str, DKIMAssessment]
) -> EmailScore:
    """Only a typed mail delivery supplies an SMTP session. Provider rates never do."""
    row, context = _delivery(evidence)
    session = context.transport if context else None
    hop = _transport_factors(row)
    signing = signature_factors(evidence, assessments)
    scope = _scope(context, hop, signing)
    claims = [ev.email for ev in evidence if isinstance(ev.email, DKIMSignature)]
    return EmailScore(
        method="email-v1",
        scope=scope,
        factors=signing if scope == "message" else [*hop, *signing],
        transport=session.outcome if session else "unreported",
        transport_issues=tuple(transport_alerts(session)),
        peer_validation=(session.certificate_validation or "unknown") if session else "unreported",
        dkim=_signing_state(context, claims),
        signature_methods=tuple(sorted({sig.signature_algorithm for sig in claims})),
        signature_policies=tuple(sorted({a.policy for a in assessments.values()})),
    )
