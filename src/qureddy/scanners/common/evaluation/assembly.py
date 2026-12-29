# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Assemble normalized facts into the canonical evaluation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.scanners.common.evaluation.builder import build_evaluation
from qureddy.scanners.common.evaluation.facts import normalize_facts

if TYPE_CHECKING:
    from qureddy.core.evaluation import PostureEvaluation
    from qureddy.core.models import (
        AxisStatus,
        Evidence,
        Finding,
        HndlExposure,
        HygieneStatus,
        PostureAxes,
        PqcSupport,
    )
    from qureddy.scanners.common.evaluation.facts import PostureSignals


def evaluate_posture(
    findings: list[Finding],
    evidence: list[Evidence],
    *,
    protocol: str,
    support: PqcSupport,
    hndl_exposure: HndlExposure,
    hygiene_status: HygieneStatus,
    signals: PostureSignals | None = None,
    protocol_hygiene: AxisStatus | None = None,
    priority_action: str | None = None,
) -> PostureEvaluation:
    """Build one evaluation from adapter records and stable posture axes."""
    return build_evaluation(
        normalize_facts(
            findings,
            evidence,
            protocol=protocol,
            support=support,
            hndl_exposure=hndl_exposure,
            hygiene_status=hygiene_status,
            signals=signals,
            protocol_hygiene=protocol_hygiene,
        ),
        priority_action=priority_action,
    )


def evaluate_posture_state(
    findings: list[Finding],
    evidence: list[Evidence],
    protocol: str,
    axes: PostureAxes,
    hndl_exposure: HndlExposure,
    hygiene_status: HygieneStatus,
    *,
    signals: PostureSignals | None = None,
    priority_action: str | None = None,
) -> PostureEvaluation:
    """Evaluate the already-resolved canonical posture state."""
    return evaluate_posture(
        findings,
        evidence,
        protocol=protocol,
        support=axes.pqc_support,
        hndl_exposure=hndl_exposure,
        hygiene_status=hygiene_status,
        signals=signals,
        protocol_hygiene=axes.protocol_hygiene,
        priority_action=priority_action,
    )
