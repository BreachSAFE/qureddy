# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Protocol-agnostic posture interpretation from scanner evidence.

    evidence and findings
           │
           ├─ peer facts observed → posture axes and explanatory text
           └─ local/target failure → NOT_TESTABLE / UNKNOWN text
                                      (never a fabricated peer verdict)

This module owns the cross-protocol interpretation boundary. Probe-specific
collectors own acquisition, and renderers only project this result.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.models import (
    LOCAL_CAPABILITY_CATEGORIES,
    AxisStatus,
    Evidence,
    FailureCategory,
    Finding,
    HndlExposure,
    HygieneStatus,
    ObservationType,
    PostureAxes,
    PqcSupport,
    Readiness,
    ReportTarget,
    ScanInterpretation,
    ScanSummary,
)
from qureddy.core.nist_levels import nist_levels as scoped_nist_levels
from qureddy.scanners.common.certificate_posture import certificate_posture
from qureddy.scanners.common.evaluation import (
    PostureSignals,
    derive_signals,
    evaluate_posture_state,
    tls13_not_offered,
)
from qureddy.scanners.common.evaluation import reason_codes as build_reason_codes
from qureddy.scanners.common.evaluation.display import build_display
from qureddy.scanners.common.evaluation.headline import assessment_headline as _ciso_text
from qureddy.scanners.common.evaluation.headline import ike_priority, tls_priority
from qureddy.scanners.common.rollup import (
    highest_severity,
    scan_nist_quantum_security_levels,
    scan_quscore,
    scan_readiness,
)
from qureddy.scanners.common.signature_posture import (
    protocol_hndl_exposure,
    signature_only_pqc_axis,
)

if TYPE_CHECKING:
    from datetime import datetime

    from qureddy.core.evaluation import InterpretationDisplay
    from qureddy.core.models import ScanScore

POLICY_ID = "qureddy-readiness"
POLICY_VERSION = "1"


def _is_not_testable(failure_category: FailureCategory | None) -> bool:
    return failure_category in {
        FailureCategory.TARGET_CONNECT_FAILED,
        FailureCategory.TARGET_SCAN_FAILED,
        *LOCAL_CAPABILITY_CATEGORIES,
        FailureCategory.IKE_PROBE_TIMEOUT,
        FailureCategory.IKE_TARGET_NO_RESPONSE,
        FailureCategory.IKE_OUTPUT_LIMIT,
        FailureCategory.IKE_OUTPUT_MALFORMED,
    }


def _is_pqc_unresolved(failure_category: FailureCategory | None) -> bool:
    """Return whether the PQ probe failed before establishing peer behavior."""
    return _is_not_testable(failure_category) or failure_category in {
        FailureCategory.TLS_HANDSHAKE_FAILED,
        FailureCategory.SNI_REQUIRED_OR_WRONG,
        FailureCategory.MIDDLEBOX_OR_MTU_FAILURE,
        FailureCategory.PARSE_NO_GROUP,
        FailureCategory.PARSE_AMBIGUOUS,
    }


def _has_positive_evidence(
    evidence: list[Evidence], failure_category: FailureCategory | None
) -> bool:
    """Allow peer-behaviour headlines only for successful, failure-free evidence."""
    return failure_category is None and any(
        item.failure_category is None
        and item.observation_type
        in {
            ObservationType.NEGOTIATED,
            ObservationType.OFFERED,
            ObservationType.OBSERVED,
        }
        for item in evidence
    )


def _resolve_protocol(
    findings: list[Finding], evidence: list[Evidence], protocol: str | None
) -> str:
    """Resolve and normalize the protocol before deriving any posture."""
    resolved = (
        protocol
        or next(
            (item.protocol for item in evidence if item.protocol),
            None,
        )
        or next(
            (item.protocol for item in findings if item.protocol),
            "unknown",
        )
    )
    return resolved.casefold()


def _pqc_axis(
    *,
    classical: bool,
    hybrid: bool,
    pure_pq: bool,
    hybrid_failed: bool,
    not_testable: bool,
    signature_only: tuple[PqcSupport, AxisStatus] | None = None,
) -> tuple[PqcSupport, AxisStatus]:
    if not_testable:
        return PqcSupport.NOT_TESTABLE, AxisStatus.NOT_TESTABLE
    if signature_only is not None:
        return signature_only
    if hybrid:
        return PqcSupport.HYBRID_OBSERVED, AxisStatus.HYBRID
    if pure_pq:
        return PqcSupport.PURE_PQ_OBSERVED, AxisStatus.PURE_PQ
    if classical and not hybrid_failed:
        return PqcSupport.CLASSICAL_ONLY_OBSERVED, AxisStatus.CLASSICAL
    return PqcSupport.UNKNOWN, AxisStatus.UNKNOWN


def _downgrade_axis(
    signals: PostureSignals, *, transport_unavailable: bool, pqc_unavailable: bool
) -> AxisStatus:
    has_kex = signals.classical_kex or signals.hybrid or signals.pure_pq
    if transport_unavailable:
        return AxisStatus.NOT_TESTABLE
    if pqc_unavailable and not has_kex:
        return AxisStatus.NOT_APPLICABLE
    if signals.fallback_status is not None:
        return signals.fallback_status
    if signals.downgrade_action_needed:
        return AxisStatus.ACTION_NEEDED
    return AxisStatus.ACCEPTABLE if has_kex else AxisStatus.UNKNOWN


def _authentication_axis(signals: PostureSignals, *, not_testable: bool) -> AxisStatus:
    return (
        AxisStatus.NOT_TESTABLE
        if not_testable
        else AxisStatus.CLASSICAL
        if signals.authentication_classical
        else AxisStatus.PURE_PQ
        if signals.authentication_pq
        else AxisStatus.NOT_APPLICABLE
    )


def _has_unresolved_probe_failure(signals: PostureSignals) -> bool:
    """Return whether failed coverage lacks any successful KEX observation."""
    return signals.hybrid_failed and not (
        signals.classical_kex or signals.hybrid or signals.pure_pq
    )


def _protocol_axis(
    signals: PostureSignals,
    *,
    has_findings: bool,
    not_testable: bool,
) -> AxisStatus:
    return (
        AxisStatus.NOT_TESTABLE
        if not_testable
        else AxisStatus.ACTION_NEEDED
        if any((signals.protocol_action_needed, signals.legacy_protocol, signals.weak_algorithm))
        else AxisStatus.UNKNOWN
        if _has_unresolved_probe_failure(signals)
        else AxisStatus.ACCEPTABLE
        if has_findings
        else AxisStatus.UNKNOWN
    )


def _hndl_exposure(
    *,
    protocol: str,
    classical: bool,
    hybrid: bool,
    pure_pq: bool,
    not_testable: bool,
) -> HndlExposure:
    """Classify future-quantum exposure without ranking present-day hygiene."""
    by_protocol = protocol_hndl_exposure(protocol=protocol, not_testable=not_testable)
    if by_protocol is not None:
        return by_protocol
    if hybrid or pure_pq:
        return HndlExposure.PROTECTED_DEFEASIBLE if classical else HndlExposure.PROTECTED
    if classical:
        return HndlExposure.AT_RISK
    return HndlExposure.UNKNOWN


def _hygiene_status(
    signals: PostureSignals,
    *,
    not_testable: bool,
    has_findings: bool,
) -> HygieneStatus:
    """Classify present-day hygiene independently of HNDL exposure."""
    if not_testable:
        return HygieneStatus.UNKNOWN
    if signals.hygiene_weak:
        return HygieneStatus.WEAK
    if any(
        (
            signals.legacy_protocol,
            signals.classical_kex,
            signals.authentication_classical,
            signals.downgrade_action_needed,
            signals.protocol_action_needed,
        )
    ):
        return HygieneStatus.ACTION_NEEDED
    if _has_unresolved_probe_failure(signals):
        return HygieneStatus.UNKNOWN
    return HygieneStatus.OK if has_findings else HygieneStatus.UNKNOWN


def _build_axes(
    signals: PostureSignals,
    protocol: str,
    has_findings: bool,
    evidence: list[Evidence],
    blocked: bool,
) -> PostureAxes:
    """Evaluate session axes only after routing certificate-only evidence."""
    pqc_not_testable = blocked or tls13_not_offered(evidence)

    pqc_support, key_exchange = _pqc_axis(
        classical=signals.classical_kex,
        hybrid=signals.hybrid,
        pure_pq=signals.pure_pq,
        hybrid_failed=signals.hybrid_failed,
        not_testable=pqc_not_testable,
        signature_only=signature_only_pqc_axis(
            protocol=protocol, signature_classical=signals.authentication_classical
        ),
    )

    downgrade = _downgrade_axis(
        signals,
        transport_unavailable=blocked,
        pqc_unavailable=pqc_not_testable,
    )
    authentication = _authentication_axis(signals, not_testable=blocked)
    protocol_hygiene = _protocol_axis(signals, has_findings=has_findings, not_testable=blocked)
    return PostureAxes(
        pqc_support=pqc_support,
        key_exchange=key_exchange,
        downgrade_resistance=downgrade,
        authentication=authentication,
        protocol_hygiene=protocol_hygiene,
    )


def _statuses(
    signals: PostureSignals,
    protocol: str,
    has_findings: bool,
    *,
    blocked: bool,
    unresolved: bool,
) -> tuple[HndlExposure, HygieneStatus]:
    """Compute the two independent status axes from one set of signals."""
    return (
        _hndl_exposure(
            protocol=protocol,
            classical=signals.classical_kex or signals.fallback_status is AxisStatus.ACTION_NEEDED,
            hybrid=signals.hybrid,
            pure_pq=signals.pure_pq,
            not_testable=unresolved,
        ),
        _hygiene_status(signals, not_testable=blocked, has_findings=has_findings),
    )


def _axis_display(
    findings: list[Finding],
    evidence: list[Evidence],
    protocol: str,
    axes: PostureAxes,
    statuses: tuple[HndlExposure, HygieneStatus],
    signals: PostureSignals,
    codes: tuple[str, ...],
    failure: FailureCategory | None,
) -> tuple[str, InterpretationDisplay]:
    """Resolve priority advice before building either view of the interpretation."""
    exposure, hygiene = statuses
    positive = _has_positive_evidence(evidence, failure)
    tls = (
        tls_priority(signals, evidence, findings, codes) if protocol == "tls" and positive else None
    )
    ike = ike_priority(protocol, evidence, codes, eligible=failure is None)
    if tls:
        headline, priority, impact = tls
    elif ike:
        headline, priority, _ = ike
    else:
        headline, priority = _ciso_text(
            axes, codes, positive, protocol, signals.account_without_key
        )
        if protocol == "ike" and signals.classical_kex:
            priority = None
    evaluation = evaluate_posture_state(
        findings,
        evidence,
        protocol,
        axes,
        exposure,
        hygiene,
        signals=signals,
        priority_action=priority,
    )
    if tls:
        evaluation = evaluation.model_copy(update={"hardening": impact})
    elif ike:
        evaluation = evaluation.model_copy(update={"summary": ike[2] or evaluation.summary})
    return headline, build_display(
        axes,
        hndl_exposure=exposure,
        not_testable=_is_not_testable(failure),
        evaluation=evaluation,
        protocol=protocol,
    )


def build_interpretation(
    findings: list[Finding],
    evidence: list[Evidence],
    failure_category: FailureCategory | None,
    protocol: str | None = None,
    *,
    score: ScanScore | None = None,
) -> ScanInterpretation:
    """Build stable posture axes and provenance from observed findings."""
    protocol = _resolve_protocol(findings, evidence, protocol)
    signals = derive_signals(findings, evidence, protocol=protocol)
    blocked = _is_not_testable(failure_category)
    codes = build_reason_codes(findings, evidence, failure_category, signals=signals)
    unresolved = _is_pqc_unresolved(failure_category)
    if protocol == "cert":
        auth = _authentication_axis(signals, not_testable=blocked)
        axes, hygiene, display = certificate_posture(findings, evidence, auth, score)
        exposure = HndlExposure.UNKNOWN
        headline = display.overall_status
    else:
        # A NOTIFY or experimental response establishes presence only. Hygiene stays unknown.
        assessed = bool(findings)
        if protocol == "ike":
            assessed = any(item.readiness is not Readiness.UNKNOWN for item in findings)
        axes = _build_axes(signals, protocol, assessed, evidence, blocked)
        statuses = _statuses(signals, protocol, assessed, blocked=blocked, unresolved=unresolved)
        headline, display = _axis_display(
            findings, evidence, protocol, axes, statuses, signals, codes, failure_category
        )
        exposure, hygiene = statuses
    return ScanInterpretation(
        effective=Readiness.UNKNOWN if unresolved else scan_readiness(findings, evidence),
        headline=headline,
        recommended_action=display.evaluation.recommended_action,
        display=display,
        hndl_exposure=exposure,
        hygiene_status=hygiene,
        axes=axes,
        reason_codes=codes,
        evidence_refs=tuple(ev.id for ev in evidence),
        policy_id=POLICY_ID,
        policy_version=POLICY_VERSION,
    )


def build_scan_summary(
    target: ReportTarget,
    findings: list[Finding],
    evidence: list[Evidence],
    failure_category: FailureCategory | None,
    *,
    protocol: str,
    assessed_at: datetime | None = None,
    interpretation: ScanInterpretation | None = None,
    smtp_asset_id: str | None = None,
) -> ScanSummary:
    """Use one scoring and inventory boundary even for pre-interpreted saved evidence."""
    measured = [] if _is_pqc_unresolved(failure_category) else evidence
    categories = scan_nist_quantum_security_levels(measured)
    # TLS selects successful probes independently of a failed primary attempt.
    # Email keeps unresolved DNS questions on both capture and replay.
    scored = evidence if protocol.casefold() in {"email", "tls"} else measured
    score, reason, policy, deliveries = scan_quscore(protocol, scored, findings, assessed_at)
    if interpretation is None:
        interpretation = build_interpretation(
            findings, evidence, failure_category, protocol, score=score
        )
    return ScanSummary(
        target=target.locator,
        finding_count=len(findings),
        highest_severity=highest_severity(findings),
        readiness=interpretation.effective,
        nist_levels=scoped_nist_levels(measured, smtp_asset_id=smtp_asset_id),
        nist_quantum_security_levels=categories,
        nist_quantum_security_level_max=max(categories) if categories is not None else None,
        failure_category=failure_category,
        interpretation=interpretation,
        quscore=score,
        policy_score=policy,
        delivery_scores=deliveries,
        quscore_reason=reason,
    )
