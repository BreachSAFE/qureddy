# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Postmaster v2 export → scoped rate series and compliance evidence."""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal
from typing import Literal

from pydantic import Field, StrictBool, model_validator

from qureddy.core.email_compliance import PostmasterAssessment
from qureddy.core.email_policy import Label, MailRecord

# Google Postmaster v2 MetricDefinition. Each error type has its own reasons.
_ERROR_REASONS = {
    "reject": {
        "bad_attachment",
        "bad_or_missing_ptr_record",
        "ip_in_rbls",
        "low_domain_reputation",
        "low_ip_reputation",
        "spammy_content",
        "stamp_policy_error",
        "other",
    },
    "temp_fail": {"anomalous_traffic_pattern", "other"},
}
_DELIVERY_FILTER = re.compile(
    r'error_type *= *"(reject|temp_fail)"(?: +AND +error_reason *= *"([a-z_]+)")?'
)


def _valid_delivery_filter(expression: str) -> bool:
    """An unfiltered error rate is valid. A supplied reason must belong to its error type."""
    if not expression:
        return True
    match = _DELIVERY_FILTER.fullmatch(expression)
    if not match:
        return False
    error_type, reason = match.groups()
    return reason is None or reason in _ERROR_REASONS[error_type]


class RateDefinition(MailRecord):
    """Google v2 rate family and the dimensions that define one time series."""

    kind: Literal["AUTH_SUCCESS_RATE", "TLS_ENCRYPTION_RATE", "DELIVERY_ERROR_RATE", "SPAM_RATE"]
    filter: str = Field(max_length=160)

    @property
    def series(self) -> tuple[str, str]:
        """Ignore insignificant spaces when deduplicating metrics."""
        return self.kind, self.filter.replace(" ", "")

    @model_validator(mode="after")
    def _match_filter(self) -> RateDefinition:
        if self.kind == "AUTH_SUCCESS_RATE":
            valid = bool(re.fullmatch(r'auth_type *= *"(spf|dkim|dmarc)"', self.filter))
        elif self.kind == "TLS_ENCRYPTION_RATE":
            valid = bool(re.fullmatch(r'traffic_direction *= *"(inbound|outbound)"', self.filter))
        elif self.kind == "DELIVERY_ERROR_RATE":
            valid = _valid_delivery_filter(self.filter)
        else:
            valid = not self.filter
        if not valid:
            raise ValueError("metric and filter disagree")
        return self


class DailyRate(RateDefinition):
    """One observed fraction. Missing measurements are never materialized as zero."""

    day: date
    rate: float = Field(strict=True, ge=0, le=1)

    @property
    def percent(self) -> str:
        """Keep measured fractions distinct from zero and 100% in both mail views."""
        return f"{(Decimal(str(self.rate)) * 100).normalize():f}%"


class RateQuery(MailRecord):
    """Keep requested dates and metric names, without any account or pagination token."""

    dates: tuple[date, ...] = Field(min_length=1, max_length=366)
    metrics: dict[Label, RateDefinition] = Field(min_length=1, max_length=100)

    def validate_rows(self, rows: tuple[DailyRate, ...]) -> None:
        """Reject rows outside the request before counting omissions."""
        days = set(self.dates)
        series = {metric.series for metric in self.metrics.values()}
        if len(days) != len(self.dates) or len(series) != len(self.metrics):
            raise ValueError("duplicate requested metric or date")
        if any(row.day not in days or row.series not in series for row in rows):
            raise ValueError("measurement outside requested scope")


class PostmasterReport(PostmasterAssessment):
    """Absent, empty and paginated responses are different coverage states."""

    domain: Label
    daily: tuple[DailyRate, ...] | None = None
    partial: StrictBool = False
    query: RateQuery | None = None
    parent_only: Label | None = None
    daily_error: int | None = Field(default=None, strict=True, ge=400, le=599)
    compliance_error: int | None = Field(default=None, strict=True, ge=400, le=599)

    @property
    def assessment(self) -> PostmasterAssessment | None:
        """Select only the reported conclusions for downstream finding identity."""
        if not self.compliance and not self.verdicts:
            return None
        return PostmasterAssessment(compliance=self.compliance or None, verdicts=self.verdicts)

    @property
    def missing(self) -> int | None:
        """Count omitted date and metric pairs only when a request is available."""
        if self.query is None:
            return None
        return len(self.query.dates) * len(self.query.metrics) - len(self.daily or ())

    @property
    def supplied(self) -> bool:
        """Even an empty response or recorded provider error carries coverage."""
        return any(
            value is not None
            for value in (
                self.daily,
                self.compliance,
                self.verdicts or None,
                self.daily_error,
                self.compliance_error,
                self.parent_only,
            )
        )

    @model_validator(mode="after")
    def _check_rates(self) -> PostmasterReport:
        if self.partial and self.daily is None:
            raise ValueError("pagination requires a daily response")
        rows = self.daily or ()
        if len({(r.day, r.series) for r in rows}) != len(rows):
            raise ValueError("duplicate Postmaster daily metric")
        if self.query:
            self.query.validate_rows(rows)
        if self.daily_error and self.daily is not None and not self.partial:
            raise ValueError("an interrupted query cannot be complete")
        return self

    @model_validator(mode="after")
    def _check_compliance(self) -> PostmasterReport:
        has_data = self.compliance is not None or bool(self.verdicts)
        if self.compliance_error and (has_data or self.parent_only):
            raise ValueError("contradictory compliance error")
        if self.parent_only and (
            has_data or not self.domain.lower().endswith("." + self.parent_only.lower())
        ):
            raise ValueError("invalid parent-only compliance data")
        return self
