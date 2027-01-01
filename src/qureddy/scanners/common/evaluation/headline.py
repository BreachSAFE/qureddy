# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Interpretation axes and reasons → headline and any priority remediation."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.ike import NOTIFICATION_RULES, REJECTION
from qureddy.core.models import AxisStatus, PqcSupport
from qureddy.core.protocol_score import ike_exposure_source
from qureddy.core.quscore import negotiated_pq_groups
from qureddy.core.rules import rule_text
from qureddy.scanners.common.signature_posture import signature_only_ciso_text

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, Finding, PostureAxes
    from qureddy.scanners.common.evaluation.facts import PostureSignals


def ike_priority(
    protocol: str, evidence: list[Evidence], codes: tuple[str, ...], *, eligible: bool
) -> tuple[str, str, str | None] | None:
    """Explain the observation selected by the exposure policy."""
    if protocol != "ike":
        return None
    selected = ike_exposure_source(evidence)
    if selected is None:
        return _ike_silence(evidence) if eligible else None
    rule, row = selected
    if rule in NOTIFICATION_RULES:
        return _ike_reply_priority(rule, evidence, codes) if eligible else None
    return _ike_exposure_priority(rule, row)


def _ike_exposure_priority(rule: str, row: Evidence) -> tuple[str, str, str | None]:
    """Use the selected observation to describe the exposed group."""
    action = "action" if rule in {"ike.v1.present", "ike.dh.weak"} else "remediation"
    summary = None
    if rule == "ike.dh.weak":
        summary = rule_text(
            rule, "summary", algorithm=row.algorithm or "DH", group=str(row.ike_group_id)
        )
    return rule_text(rule, "headline"), rule_text(rule, action), summary


def _ike_silence(evidence: list[Evidence]) -> tuple[str, str, str] | None:
    """Require a completed, silent probe before recommending a network check."""
    if not evidence or any(r.evidence_type != "ike.mode.no_response" for r in evidence):
        return None
    return (
        rule_text("ike.exposure", "headline"),
        rule_text("ike.exposure", "remediation"),
        rule_text("ike.exposure", "summary"),
    )


def _ike_reply_priority(
    rule: str, evidence: list[Evidence], codes: tuple[str, ...]
) -> tuple[str, str, str]:
    """Name only the exchange modes with observed rejections."""
    action = rule_text(rule, "remediation")
    if "ike_all_proposals_rejected" in codes:
        return rule_text(REJECTION, "headline"), action, rule_text(REJECTION, "summary")
    if rule == REJECTION:
        modes = {r.ike_exchange_mode for r in evidence if r.evidence_type == "ike.notify"}
        if modes == {"ikev2"}:
            return (
                rule_text(rule, "headline", outcome="ikev2"),
                action,
                rule_text(rule, "summary", outcome="ikev2"),
            )
    return rule_text(rule, "title") + ".", action, rule_text(rule, "description")


def tls_priority(
    signals: PostureSignals,
    evidence: list[Evidence],
    findings: list[Finding],
    codes: tuple[str, ...],
) -> tuple[str, str | None, str] | None:
    """Pair the priority headline and action with their impact on the service."""
    if "tls_name_mismatch" in codes:
        return (
            "The certificate does not match the server name",
            "Serve a certificate whose subject alternative name matches the requested host.",
            "Clients that verify the server name will reject this certificate.",
        )
    if "tls_chain_verification_failed" in codes:
        return (
            "Certificate chain verification failed",
            "Check the presented chain and verify it against the intended trust store.",
            "Clients using this trust store cannot authenticate the server with the supplied chain.",
        )
    if signals.weak_algorithm:
        return _weak_cipher_priority(findings)
    return _hybrid_priority(signals, evidence)


def _weak_cipher_priority(findings: list[Finding]) -> tuple[str, str, str] | None:
    """Only name 3DES when a transport finding identifies the family."""
    if any(
        item.rule_id == "tls.transport.weak" and weak_cipher_family(item.algorithm or "") == "3DES"
        for item in findings
    ):
        return (
            "The server still accepts 3DES",
            "Disable 3DES and require TLS 1.3 with hybrid key exchange.",
            "Sessions using 3DES fall below NIST requirements for new encryption.",
        )
    return None


def _hybrid_priority(
    signals: PostureSignals, evidence: list[Evidence]
) -> tuple[str, str | None, str] | None:
    """Require evidence for both the proposed minimum and the accepted alternative."""
    if (
        signals.fallback_status is AxisStatus.ACCEPTABLE
        and signals.classical_certificate
        and not signals.legacy_protocol
    ):
        return (
            "The certificate chain uses classical signatures",
            None,
            "A future quantum computer could forge classical signatures used to verify the server.",
        )
    return _x25519_priority(signals, evidence)


def _x25519_priority(
    signals: PostureSignals, evidence: list[Evidence]
) -> tuple[str, str, str] | None:
    """Describe the classical alternative only for the matching hybrid group."""
    if signals.classical_alternative != "X25519":
        return None
    hybrid = negotiated_pq_groups(evidence).get("X25519MLKEM768")
    if hybrid is None or hybrid.protocol_version != "TLSv1.3":
        return None
    return (
        "Long-term confidentiality is at risk",
        "Require hybrid key exchange for data that must remain confidential for years. "
        "Verify client compatibility, then disable classical-only connections.",
        "The server accepts hybrid TLS 1.3, standalone X25519 and legacy TLS."
        if signals.legacy_protocol
        else "The server accepts both hybrid TLS 1.3 and standalone X25519.",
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
