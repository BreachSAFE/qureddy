# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CISO evaluation models kept separate from the broad domain model module."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from qureddy.core.vocabulary import (  # noqa: TC001
    AxisStatus,
    HndlExposure,
    HygieneStatus,
    PqcSupport,
    Readiness,
)

_FROZEN = ConfigDict(frozen=True, extra="forbid")


class PostureEvaluation(BaseModel):
    """Evidence-backed, protocol-neutral CISO evaluation."""

    model_config = _FROZEN

    summary: str
    hndl_risk: str
    protection: str
    hardening: str
    recommended_action: str
    observed_facts: tuple[str, ...] = Field(default_factory=tuple)


def _default_posture_evaluation() -> PostureEvaluation:
    """Keep deserialization of pre-0.2.58 interpretation JSON additive."""
    return PostureEvaluation(
        summary="Posture evaluation unavailable",
        hndl_risk="Exposure is unknown",
        protection="Post-quantum protection could not be confirmed",
        hardening="Security hygiene could not be assessed",
        recommended_action="Resolve probe limitations and re-run the assessment.",
    )


class InterpretationDisplay(BaseModel):
    """CISO-facing interpretation text derived from stable status axes."""

    model_config = _FROZEN

    overall_status: str
    quantum_protection: str
    future_quantum_risk: str
    current_hygiene: str
    evaluation: PostureEvaluation = Field(default_factory=_default_posture_evaluation)


class PostureAxes(BaseModel):
    """Independent posture dimensions derived from observed evidence."""

    model_config = _FROZEN

    pqc_support: PqcSupport
    key_exchange: AxisStatus
    downgrade_resistance: AxisStatus
    authentication: AxisStatus
    protocol_hygiene: AxisStatus


class ScanInterpretation(BaseModel):
    """Explain the readiness rollup without changing the legacy verdict."""

    model_config = _FROZEN

    effective: Readiness
    headline: str
    recommended_action: str
    display: InterpretationDisplay
    hndl_exposure: HndlExposure
    hygiene_status: HygieneStatus
    axes: PostureAxes
    reason_codes: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    policy_id: str
    policy_version: str
