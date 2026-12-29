# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Interpretation axes and reasons → headline and any priority remediation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.models import AxisStatus, PqcSupport
from qureddy.core.quscore import negotiated_pq_groups
from qureddy.scanners.common.signature_posture import signature_only_ciso_text

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, Finding, PostureAxes
    from qureddy.scanners.common.evaluation.facts import PostureSignals


def tls_priority(
    signals: PostureSignals,
    evidence: list[Evidence],
    findings: list[Finding],
    codes: tuple[str, ...],
) -> tuple[str, str | None] | None:
    """Resolve failed identity checks before recommending transport or signing upgrades."""
    if "tls_name_mismatch" in codes:
        return (
            "Certificate identity mismatch",
            "Serve a certificate whose subject alternative name matches the requested host.",
        )
    if "tls_chain_verification_failed" in codes:
        return (
            "Certificate chain verification failed",
            "Check the presented chain and verify it against the intended trust store.",
        )
    if signals.weak_algorithm:
        if any(
            item.rule_id == "tls.transport.weak"
            and weak_cipher_family(item.algorithm or "") == "3DES"
            for item in findings
        ):
            return "3DES accepted", "Disable 3DES and require TLS 1.3 with hybrid key exchange."
        return None
    return _hybrid_priority(signals, evidence)


def _hybrid_priority(
    signals: PostureSignals, evidence: list[Evidence]
) -> tuple[str, str | None] | None:
    """Require evidence for both the proposed minimum and the accepted alternative."""
    if (
        signals.fallback_status is AxisStatus.ACCEPTABLE
        and signals.classical_certificate
        and not signals.legacy_protocol
    ):
        return "Classical signature in the certificate chain", None
    if signals.classical_alternative != "X25519":
        return None
    hybrid = negotiated_pq_groups(evidence).get("X25519MLKEM768")
    if hybrid is None or hybrid.protocol_version != "TLSv1.3":
        return None
    return (
        "Server accepts standalone X25519 and legacy TLS"
        if signals.legacy_protocol
        else "Server accepts standalone X25519",
        "Require TLS 1.3 with X25519MLKEM768 as the minimum key exchange. "
        "Disable standalone X25519.",
    )


def assessment_headline(
    axes: PostureAxes,
    reasons: tuple[str, ...],
    has_positive_evidence: bool,
    protocol: str = "",
    account_without_key: bool = False,
) -> tuple[str, str | None]:
    """Priority issues take precedence over routine key-exchange guidance."""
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
            "Disable TLS 1.0/1.1 and re-scan the endpoint.",
        )
    if _inconclusive_hybrid(reasons, has_positive_evidence, axes.pqc_support):
        return (
            "PQC support could not be confirmed; classical key exchange was observed.",
            "Verify the target TLS terminator supports the requested hybrid group and re-scan.",
        )
    return _HEADLINES.get(axes.pqc_support, "PQC posture is unknown."), None


_HEADLINES = {
    PqcSupport.PURE_PQ_OBSERVED: "Pure post-quantum key exchange was observed.",
    PqcSupport.HYBRID_OBSERVED: "Hybrid post-quantum key exchange was observed.",
    PqcSupport.NOT_TESTABLE: "PQC posture could not be tested.",
    PqcSupport.CLASSICAL_ONLY_OBSERVED: "Only classical key exchange was observed.",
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
