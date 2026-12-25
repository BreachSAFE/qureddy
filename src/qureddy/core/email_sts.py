# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""MTA-STS HTTPS retrieval at scan time, separate from delivery and DNS publication."""

from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, StrictBool, model_validator

from qureddy.core.email_policy import MAX_STS_AGE_SECONDS, Digest, Label, MailRecord

type STSResult = Literal["validated", "unavailable", "certificate", "redirect", "http", "invalid"]


class STSObservation(MailRecord):
    """Retain verified policy facts and sanitized failures without publishing the document."""

    domain: Label
    observed_at: AwareDatetime
    policy_id: str = Field(pattern=r"^[a-zA-Z0-9]{1,32}$")
    result: STSResult
    sha256: Digest | None = None
    mode: Literal["enforce", "testing", "none"] | None = None
    max_age: int | None = Field(default=None, strict=True, ge=0, le=MAX_STS_AGE_SECONDS)
    mx_match: StrictBool | None = None

    @model_validator(mode="after")
    def _bound(self) -> STSObservation:
        """Only accepted HTTPS content can make claims about an MX or policy mode."""
        content = (self.sha256, self.mode, self.max_age)
        if self.result == "validated":
            if None in content or (self.mode == "none" and self.mx_match is not None):
                raise ValueError("invalid MTA-STS policy observations")
        elif any(field is not None for field in (*content, self.mx_match)):
            raise ValueError("unsuccessful MTA-STS retrieval cannot attest policy content")
        return self

    def applies_to(self, domain: str) -> bool:
        """Scope the result to publication at retrieval time, never a delivered message."""
        return (self.domain, self.result, self.mode, self.mx_match) == (
            domain,
            "validated",
            "enforce",
            True,
        ) and bool(self.max_age)
