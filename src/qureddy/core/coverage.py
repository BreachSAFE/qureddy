# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical collector coverage receipts."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from qureddy.core.vocabulary import CoverageState as CoverageState  # noqa: TC001, PLC0414
from qureddy.core.vocabulary import FailureCategory as FailureCategory  # noqa: TC001, PLC0414

FROZEN = ConfigDict(frozen=True, extra="forbid")


class CoverageReceipt(BaseModel):
    """One collector/runtime/scope coverage result preserved in ScanResult."""

    model_config = FROZEN

    collector: str
    runtime: str | None = None
    scope: str
    state: CoverageState
    reason: str | None = None
    failure_category: FailureCategory | None = None
    duration_ms: int | None = Field(default=None, ge=0, exclude_if=lambda value: value is None)
