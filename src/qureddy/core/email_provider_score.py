# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Observed Postmaster evidence → one provider-only QuScore factor (#1643).

Daily TLS fractions → lowest reported day and direction, scaled to 0-550
No TLS fraction → explicit ENCRYPTION compliance only, capped at 100
No measurement or applicable decision → no factor

These project weights describe provider observations. They establish no
negotiation parameters, peer identity or protection for an individual message.
"""

from __future__ import annotations

from decimal import Decimal
from typing import TYPE_CHECKING

from qureddy.core.email_provider import DailyRate, PostmasterReport
from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor
from qureddy.core.vocabulary import ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from datetime import date

    from qureddy.core.email_policy import DeliveryContext
    from qureddy.core.models import Evidence

type _Report = tuple[str, PostmasterReport]
type _Sample = tuple[str, PostmasterReport, DailyRate]
_COMPLIANCE_POINTS = 100


def _reports(evidence: Sequence[Evidence]) -> Iterator[_Report]:
    """Keep successful observations, including returned rows from interrupted queries."""
    for item in evidence:
        origin = item.protocol, item.evidence_type, item.observation_type
        if origin != ("email", "email.postmaster", ObservationType.OBSERVED):
            continue
        if isinstance(item.email, PostmasterReport) and item.failure_category is None:
            yield item.id, item.email


def _rank(sample: _Sample) -> tuple[float, str, date, str]:
    """Choose the weakest rate before rounding and break ties independently of page order."""
    source, _, row = sample
    return row.rate, source, row.day, row.series[1]


def _rate_factor(source: str, report: PostmasterReport, row: DailyRate) -> ScoreFactor:
    """Truncate fractional points without losing precision in the displayed measurement."""
    rate = Decimal(str(row.rate))
    percent = f"{(rate * 100).normalize():f}%"
    label = (
        f"Postmaster {report.domain} · lowest daily TLS encryption {percent} · "
        f"{row.day} · {row.series[1]}"
    )
    if report.partial:
        label += " · partial export"
    if report.daily_error:
        label += f" · HTTP {report.daily_error}"
    if report.missing:
        label += f" · missing measurements {report.missing}"
    return ScoreFactor(
        category=ScoreCategory.PROVIDER,
        factor=label,
        points=int(rate * (QUSCORE_MAX - QUSCORE_MIN)),
        source=source,
    )


def _compliance_factors(reports: Sequence[_Report]) -> list[ScoreFactor]:
    """A provider decision applies only to its exact domain and supplies no percentage."""
    candidates = []
    for source, report in reports:
        if report.parent_only or report.compliance_error:
            continue
        state = (report.compliance or {}).get("ENCRYPTION")
        if state in {"COMPLIANT", "NEEDS_WORK"}:
            points = _COMPLIANCE_POINTS if state == "COMPLIANT" else 0
            candidates.append((points, source, report.domain, state))
    if not candidates:
        return []
    points, source, domain, state = min(candidates)
    return [
        ScoreFactor(
            category=ScoreCategory.PROVIDER,
            factor=f"Postmaster {domain} · ENCRYPTION {state} · compliance only, no measured rate",
            points=points,
            source=source,
        )
    ]


def provider_factors(evidence: Sequence[Evidence]) -> list[ScoreFactor]:
    """Use one measured encryption fraction or one compliance decision, never both."""
    reports = tuple(_reports(evidence))
    samples = (
        (source, report, row)
        for source, report in reports
        for row in report.daily or ()
        if row.kind == "TLS_ENCRYPTION_RATE"
    )
    weakest = min(samples, key=_rank, default=None)
    if weakest is None:
        return _compliance_factors(reports)
    return [_rate_factor(*weakest)]


def has_receiver_result(context: DeliveryContext) -> bool:
    """A trusted receiver can report a decision without providing the original."""
    return bool(
        context.source
        and context.policy
        and context.policy.receiver_dkim in {"pass", "fail", "none"}
    )


def receiver_factors(row: Evidence, context: DeliveryContext) -> list[ScoreFactor]:
    """Only an attributed receiver can report a DKIM decision without a local check."""
    if not context.policy or not has_receiver_result(context):
        return []
    result = context.policy.receiver_dkim
    return [
        ScoreFactor(
            category=ScoreCategory.PROVIDER,
            source=row.id,
            factor=f"{context.source} · receiver DKIM {result}, key strength unreported",
            points=100 if result == "pass" else 0,
        )
    ]
