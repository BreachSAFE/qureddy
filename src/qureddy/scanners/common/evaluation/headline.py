# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Interpretation axes and reasons → headline and recommended action."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.models import PqcSupport
from qureddy.scanners.common.signature_posture import signature_only_ciso_text

if TYPE_CHECKING:
    from qureddy.core.models import PostureAxes


def assessment_headline(
    axes: PostureAxes,
    reasons: tuple[str, ...],
    has_positive_evidence: bool,
    protocol: str = "",
    account_without_key: bool = False,
) -> tuple[str, str]:
    """Create deterministic headline/action text from structured reasons."""
    signature_only = signature_only_ciso_text(
        protocol=protocol, account_without_key=account_without_key
    )
    if signature_only is not None:
        return signature_only
    if "weak_classical_algorithm_observed" in reasons:
        return (
            "Classically weak algorithm exposure was observed.",
            "Remove weak algorithms and re-scan the endpoint.",
        )
    if "tls13_not_offered" in reasons:
        return "TLS 1.3 key exchange unavailable.", "Review TLS 1.3 support and re-scan."
    if "hybrid_pqc_observed" in reasons and "deprecated_protocol_observed" in reasons:
        return (
            "Hybrid PQC is available, but legacy protocol exposure remains.",
            "Disable TLS 1.0/1.1 and remove classical fallback where compatible.",
        )
    if _inconclusive_hybrid(reasons, has_positive_evidence, axes.pqc_support):
        return (
            "PQC support could not be confirmed; classical key exchange was observed.",
            "Verify the target TLS terminator supports the requested hybrid group and re-scan.",
        )
    return _CISO_TEXT_BY_SUPPORT.get(
        axes.pqc_support,
        ("PQC posture is unknown.", "Resolve probe limitations and re-run the assessment."),
    )


_CISO_TEXT_BY_SUPPORT: dict[PqcSupport, tuple[str, str]] = {
    PqcSupport.PURE_PQ_OBSERVED: (
        "Pure post-quantum key exchange was observed.",
        "Continue monitoring negotiated posture.",
    ),
    PqcSupport.HYBRID_OBSERVED: (
        "Hybrid post-quantum key exchange was observed.",
        "Continue monitoring negotiated posture.",
    ),
    PqcSupport.NOT_TESTABLE: (
        "PQC posture could not be tested.",
        "Resolve the scan failure and re-run the assessment.",
    ),
    PqcSupport.CLASSICAL_ONLY_OBSERVED: (
        "Only classical key exchange was observed.",
        "Enable a supported hybrid group and re-run the assessment.",
    ),
}


def _inconclusive_hybrid(reasons: tuple[str, ...], observed: bool, support: PqcSupport) -> bool:
    return (
        "hybrid_probe_failed" in reasons
        and observed
        and support
        not in {
            PqcSupport.HYBRID_OBSERVED,
            PqcSupport.PURE_PQ_OBSERVED,
            PqcSupport.NOT_TESTABLE,
        }
    )
