# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Protocol-neutral posture evaluation."""

from __future__ import annotations

from qureddy.scanners.common.evaluation.assembly import evaluate_posture, evaluate_posture_state
from qureddy.scanners.common.evaluation.builder import build_evaluation
from qureddy.scanners.common.evaluation.facts import (
    PostureFacts,
    PostureSignals,
    derive_signals,
    normalize_facts,
    tls13_not_offered,
)
from qureddy.scanners.common.evaluation.legacy_tls import legacy_tls_guidance
from qureddy.scanners.common.evaluation.reasons import reason_codes

__all__ = [
    "PostureFacts",
    "PostureSignals",
    "build_evaluation",
    "derive_signals",
    "evaluate_posture",
    "evaluate_posture_state",
    "legacy_tls_guidance",
    "normalize_facts",
    "reason_codes",
    "tls13_not_offered",
]
