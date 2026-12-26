# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Postmaster v2 domains.getComplianceStatus → exact-domain compliance evidence.

    rowData → requirement states
    separate verdicts → state and optional provider reason code

Only published codes may cross either the saved-export or normalized receipt
boundary. Verdict reasons are scoped by Google to distinct result families.
See https://developers.google.com/workspace/gmail/postmaster/reference/rest/v2/domains/getComplianceStatus
"""

from __future__ import annotations

from typing import Literal, get_args

from pydantic import Field, model_validator

from qureddy.core.email_policy import MailRecord

ComplianceState = Literal["COMPLIANT", "NEEDS_WORK", "STATE_UNSPECIFIED"]
ComplianceRequirement = Literal[
    "COMPLIANCE_REQUIREMENT_UNSPECIFIED",
    "SPF",
    "DKIM",
    "SPF_AND_DKIM",
    "DMARC_POLICY",
    "DMARC_ALIGNMENT",
    "MESSAGE_FORMATTING",
    "DNS_RECORDS",
    "ENCRYPTION",
    "USER_REPORTED_SPAM_RATE",
    "ONE_CLICK_UNSUBSCRIBE",
    "HONOR_UNSUBSCRIBE",
]
VerdictKind = Literal["deliverability_status", "one_click_unsubscribe", "honor_unsubscribe"]
_DeliverabilityReason = Literal[
    "MESSAGE_VOLUME_LOW",
    "SMTP_ERRORS_HIGH",
    "SENDER_NOT_COMPLIANT",
    "SPAM_RATE_HIGH",
    "USER_FEEDBACK_NEGATIVE",
    "USER_FEEDBACK_LOW",
    "USER_FEEDBACK_POSITIVE",
]
_OneClickReason = Literal[
    "NO_UNSUB_GENERAL", "NO_UNSUB_SPAM_REPORTS", "NO_UNSUB_PROMO_SPAM_REPORTS"
]
_HonorReason = Literal[
    "NOT_HONORING",
    "NOT_HONORING_TOO_FEW_CAMPAIGNS",
    "NOT_HONORING_TOO_MANY_CAMPAIGNS",
]
VerdictReason = (
    _DeliverabilityReason | _OneClickReason | _HonorReason | Literal["REASON_UNSPECIFIED"]
)


class PostmasterVerdict(MailRecord):
    """A provider verdict independent of any similarly named requirement row."""

    status: ComplianceState | None = None
    reason: VerdictReason | None = None

    def check_kind(self, kind: VerdictKind) -> None:
        """Google permits a reason on compliant deliverability only."""
        if self.reason is None:
            return
        if kind != "deliverability_status" and self.status == "COMPLIANT":
            raise ValueError("compliant unsubscribe verdict requires an empty reason")
        _check_reason_family(kind, self.reason)


def _check_reason_family(kind: VerdictKind, reason: VerdictReason) -> None:
    """Only the unspecified code is shared across all three Google verdicts."""
    if reason == "REASON_UNSPECIFIED":
        return
    families = {
        "deliverability_status": _DeliverabilityReason,
        "one_click_unsubscribe": _OneClickReason,
        "honor_unsubscribe": _HonorReason,
    }
    if reason not in get_args(families[kind]):
        raise ValueError("reason does not match Postmaster verdict")


class PostmasterAssessment(MailRecord):
    """A provider conclusion excludes the measurement window and individual daily rates."""

    compliance: dict[ComplianceRequirement, ComplianceState] | None = None
    verdicts: dict[VerdictKind, PostmasterVerdict] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_verdicts(self) -> PostmasterAssessment:
        for kind, verdict in self.verdicts.items():
            verdict.check_kind(kind)
        return self
