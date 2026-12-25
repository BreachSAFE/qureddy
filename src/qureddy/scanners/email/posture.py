# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical email evidence → scoped axes → one interpretation and next action.

    Saved SMTP session → hop confidentiality and certificate check
    Message            → signing method and verifier result
    Policy or provider → attributed observations, never a negotiated exchange

The least protected recorded route sets exposure. Other observations still
establish capability, never domain readiness or fallback behavior.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.email import OFFLINE_DKIM_SOURCE, DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_scope import has_bound_negotiation, scoped_observations
from qureddy.core.email_transport import transport_alerts
from qureddy.core.evaluation import (
    InterpretationDisplay,
    PostureAxes,
    PostureEvaluation,
    ScanInterpretation,
)
from qureddy.core.vocabulary import AxisStatus, HndlExposure, HygieneStatus, PqcSupport, Readiness
from qureddy.scanners.common.posture import POLICY_ID, POLICY_VERSION
from qureddy.scanners.email.posture_facts import observed_email_facts

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.email_policy import MailRoute, MailSession
    from qureddy.core.models import Evidence, ScanResult


_SUPPORT = {
    AxisStatus.HYBRID: PqcSupport.HYBRID_OBSERVED,
    AxisStatus.PURE_PQ: PqcSupport.PURE_PQ_OBSERVED,
    AxisStatus.CLASSICAL: PqcSupport.CLASSICAL_ONLY_OBSERVED,
}
# Exposure prioritizes a known classical route, then an unknown exchange.
# Capability above records observed PQ support even on a mixed route set.
_EXCHANGE_REASON = {
    AxisStatus.CLASSICAL: "classical_kex_negotiated",
    AxisStatus.UNKNOWN: "smtp_exchange_unknown",
    AxisStatus.HYBRID: "hybrid_pqc_observed",
    AxisStatus.PURE_PQ: "pure_pq_observed",
}
_SESSION_OUTCOMES = {
    "smtp_plaintext": "This SMTP hop carried plaintext.",
    "smtp_starttls_unavailable": "STARTTLS was unavailable. Delivery after this attempt is unknown.",
    "smtp_starttls_failed": "STARTTLS failed. Delivery after this attempt is unknown.",
    "smtp_unknown": "Encryption of this SMTP hop is unknown.",
}
_TRANSPORT_ISSUES = {
    "smtp_plaintext": "Require authenticated TLS for this SMTP route before sending sensitive mail.",
    "smtp_certificate_fail": "Resolve the SMTP peer certificate validation failure on this route.",
    "smtp_starttls_failed": "Review the failed STARTTLS handshake and record the retry outcome.",
    "smtp_starttls_unavailable": "Check STARTTLS availability on the recorded SMTP route.",
    "smtp_exchange_policy": "Replace the deprecated TLS 1.2 exchange on this route.",
    "deprecated_protocol_observed": "Disable obsolete TLS versions and verify a new SMTP session.",
    "weak_classical_algorithm_observed": "Replace the weak cipher used on this SMTP hop.",
}
_MESSAGE_ISSUES = {
    "dkim_prohibited": "Replace the prohibited DKIM signing method or key and verify a new message.",
    "dkim_fail": "Check the failed DKIM signature against the original message and signing key.",
    "dkim_below_recommendation": "Replace the undersized DKIM key and verify a new message.",
    "receiver_dkim_fail": "Review the receiver's DKIM failure against the original message.",
    "receiver_compauth_fail": "Review the receiver's composite authentication reason.",
    "receiver_spf_fail": "Review the receiver's SPF result for the checked identity.",
    "receiver_dmarc_fail": "Check sender alignment against the receiver's DMARC result.",
    "dkim_unsigned": "Check why the examined message was sent without a DKIM signature.",
}
_ROUTE_ISSUES = {
    "tlsa_mismatch": "Check the recorded TLSA mismatch for the recipient MX.",
    "sts_mx_mismatch": "Check the recipient MX against the saved MTA-STS policy.",
}


def _exchange(item: Evidence) -> AxisStatus:
    """Treat category zero as known classical, never as missing."""
    if not has_bound_negotiation(item):
        return AxisStatus.UNKNOWN
    profile = classify_key_exchange(item.negotiated_group or "")
    if not profile or profile.nist_quantum_security_level is None:
        return AxisStatus.UNKNOWN
    if profile.nist_quantum_security_level == 0:
        return AxisStatus.CLASSICAL
    return AxisStatus.HYBRID if profile.is_hybrid else AxisStatus.PURE_PQ


def _transport_reasons(session: MailSession) -> Iterator[str]:
    yield f"smtp_{session.outcome}"
    yield f"smtp_certificate_{session.certificate_validation or 'unknown'}"
    for code in transport_alerts(session):
        yield code
        if code.startswith("tls12."):
            yield "smtp_exchange_policy"


def _route_reasons(route: MailRoute) -> Iterator[str]:
    yield "email_route"
    if route.tlsa == "mismatch":
        yield "tlsa_mismatch"
    if route.sts_fetch == "validated" and route.sts_mx_match is False:
        yield "sts_mx_mismatch"


def _provider_reasons(report: PostmasterReport) -> Iterator[str]:
    yield "postmaster_aggregate"
    if report.parent_only:
        yield "postmaster_parent_only"
    if report.compliance and "NEEDS_WORK" in report.compliance.values():
        yield "postmaster_requirement_needs_work"
    yield from _provider_coverage(report)


def _provider_coverage(report: PostmasterReport) -> Iterator[str]:
    observations = {
        "postmaster_error": report.daily_error or report.compliance_error,
        "postmaster_partial": report.partial,
        "postmaster_missing_rates": report.missing,
        "postmaster_no_rates": report.daily == (),
    }
    yield from (code for code, observed in observations.items() if observed)


def _delivery_reasons(item: Evidence, delivery: DeliveryContext) -> Iterator[str]:
    yield "email_local"
    if delivery.message_sha256:
        yield f"dkim_{delivery.dkim_examination}"
    if delivery.transport:
        yield from _transport_reasons(delivery.transport)
    if delivery.transport or delivery.message_sha256:
        yield _EXCHANGE_REASON[_exchange(item)]
    if policy := delivery.policy:
        yield "email_policy"
        verdicts = {
            "dkim": policy.receiver_dkim,
            "compauth": policy.receiver_compauth,
            "spf": policy.receiver_spf,
            "dmarc": policy.receiver_dmarc,
        }
        yield from (f"receiver_{name}_{value}" for name, value in verdicts.items() if value)
    if delivery.route:
        yield from _route_reasons(delivery.route)


def _method_reasons(item: Evidence) -> Iterator[str]:
    if item.source == OFFLINE_DKIM_SOURCE:
        yield "dkim_supplied_key"
    if item.nist_quantum_security_level == 0:
        yield "classical_dkim_method"


def _reasons(result: ScanResult) -> set[str]:
    """Associate findings only with the scoped signature rows retained in the assessment."""
    assessments = result.dkim_by_evidence()
    reasons: set[str] = set()
    for item in result.evidence:
        data = item.email
        if isinstance(data, DeliveryContext):
            if "email_local" in reasons:
                reasons.add("multiple_deliveries")
            reasons.update(_delivery_reasons(item, data))
        elif isinstance(data, PostmasterReport):
            reasons.update(_provider_reasons(data))
        elif isinstance(data, DKIMSignature):
            reasons.update(_method_reasons(item))
            if claim := assessments.get(item.id):
                reasons.update((f"dkim_{claim.verdict}", f"dkim_{claim.policy}"))
        elif item.dns is not None:
            reasons.add("email_dns")
    return reasons


def _exchange_axes(reasons: set[str]) -> tuple[AxisStatus, PqcSupport]:
    """Report the least protected exchange and the strongest demonstrated capability."""
    observed = tuple(axis for axis, code in _EXCHANGE_REASON.items() if code in reasons)
    exchange = observed[0] if observed else AxisStatus.UNKNOWN
    support = next(
        (value for axis, value in _SUPPORT.items() if axis in observed), PqcSupport.UNKNOWN
    )
    return exchange, support


def _axes(reasons: set[str]) -> PostureAxes:
    exchange, support = _exchange_axes(reasons)
    authentication = AxisStatus.UNKNOWN
    if "classical_dkim_method" in reasons:
        authentication = AxisStatus.CLASSICAL
    if "smtp_certificate_fail" in reasons:
        authentication = AxisStatus.ACTION_NEEDED
    return PostureAxes(
        pqc_support=support,
        key_exchange=exchange,
        authentication=authentication,
        downgrade_resistance=AxisStatus.UNKNOWN,
        protocol_hygiene=(
            AxisStatus.ACTION_NEEDED
            if reasons.intersection(_TRANSPORT_ISSUES)
            else AxisStatus.UNKNOWN
        ),
    )


def _exposure(axes: PostureAxes, reasons: set[str]) -> tuple[HndlExposure, str]:
    """Avoid a protected verdict when any recorded hop is exposed or unresolved."""
    if "smtp_plaintext" in reasons:
        return HndlExposure.AT_RISK, "A recorded SMTP hop exposed plaintext at delivery."
    if axes.key_exchange is AxisStatus.CLASSICAL:
        return HndlExposure.AT_RISK, "Traffic on a recorded classical hop is at risk."
    if (
        axes.key_exchange in {AxisStatus.HYBRID, AxisStatus.PURE_PQ}
        and "weak_classical_algorithm_observed" not in reasons
    ):
        if "multiple_deliveries" in reasons:
            return HndlExposure.PROTECTED, "Observed exchanges reduce exposure on recorded hops."
        return HndlExposure.PROTECTED, "This exchange reduces future decryption risk on this hop."
    return HndlExposure.UNKNOWN, "Future decryption risk is unknown."


def _unexamined_summary(reasons: set[str]) -> str:
    """Keep a receiver verdict distinct from a local signature check."""
    for code in sorted(reasons):
        if code.startswith("receiver_dkim_"):
            verdict = code.removeprefix("receiver_dkim_")
            return f"Receiver DKIM {verdict}. Local DKIM verification was not performed."
    return "DKIM was unexamined for this message."


def _signing_summary(reasons: set[str]) -> str:
    """An identified message has its own outcome even when a session was recorded."""
    if "dkim_unsigned" in reasons:
        return "The examined message was unsigned."
    if "dkim_unexamined" in reasons:
        return _unexamined_summary(reasons)
    if "dkim_signed" not in reasons:
        return ""
    outcomes = (
        ("dkim_pass", "pass"),
        ("dkim_fail", "fail"),
        ("dkim_temporary_error", "temporary error"),
        ("dkim_unchecked", "unchecked"),
    )
    labels = [label for code, label in outcomes if code in reasons]
    result = ", ".join(labels) or "unknown"
    if labels == ["unchecked"]:
        return "DKIM signature headers are unchecked."
    source = "Supplied-key" if "dkim_supplied_key" in reasons else "Saved"
    return f"{source} DKIM result ({result})."


def _hop_summary(axes: PostureAxes, reasons: set[str]) -> str:
    for code, explanation in _SESSION_OUTCOMES.items():
        if code in reasons:
            return explanation
    if "smtp_encrypted" in reasons:
        return {
            AxisStatus.HYBRID: "One encrypted SMTP hop used hybrid key exchange.",
            AxisStatus.PURE_PQ: "One encrypted SMTP hop used post-quantum key exchange.",
            AxisStatus.CLASSICAL: "One encrypted SMTP hop used classical key exchange.",
            AxisStatus.UNKNOWN: "One encrypted SMTP hop was recorded. Its key exchange is unknown.",
        }[axes.key_exchange]
    return ""


def _route_summary(axes: PostureAxes, reasons: set[str]) -> str:
    """Report the route limiting protection without merging distinct message verdicts."""
    if "smtp_plaintext" in reasons:
        return "At least one recorded SMTP delivery used plaintext."
    if axes.key_exchange is AxisStatus.CLASSICAL:
        return "At least one recorded SMTP hop used classical key exchange."
    if axes.key_exchange is AxisStatus.UNKNOWN:
        return "Key exchange is unknown for one or more saved deliveries."
    return "Recorded exchanges used hybrid or post-quantum key agreement."


def _delivery_summary(axes: PostureAxes, reasons: set[str]) -> str:
    """A successful exchange never hides independent failures across messages."""
    failures = {
        "smtp_certificate_fail": "At least one peer certificate check failed.",
        "dkim_fail": "At least one DKIM signature failed verification.",
    }
    details = (text for code, text in failures.items() if code in reasons)
    return " ".join((_route_summary(axes, reasons), *details))


def _protection(axes: PostureAxes, reasons: set[str]) -> str:
    """Keep transport and signing independent, including mixed DKIM outcomes (#1641)."""
    if "multiple_deliveries" in reasons:
        return _delivery_summary(axes, reasons)
    hop = _hop_summary(axes, reasons)
    signing = _signing_summary(reasons)
    if signing:
        return f"{hop} {signing}" if hop else f"{signing} SMTP transport is unknown."
    if hop:
        return hop
    if "email_local" in reasons:
        return "Saved mail records cannot establish protection of a delivery."
    if "email_dns" in reasons:
        return "DNS policy alone cannot establish protection of a delivery."
    return "Postmaster data cannot establish protection of a delivery."


_PROVIDER_ACTIONS = {
    "postmaster_parent_only": "Supply a Postmaster compliance report for the exact child domain.",
    "postmaster_requirement_needs_work": "Review the requirements flagged by Postmaster for this domain.",
    "postmaster_error": "Obtain the unavailable Postmaster response for the requested scope.",
    "postmaster_partial": "Include the remaining Postmaster pages for the requested dates.",
    "postmaster_missing_rates": "Supply the missing Postmaster dates and metrics.",
    "postmaster_no_rates": "Supply a Postmaster report with measurements for the requested dates.",
}
_COVERAGE_ACTIONS = {
    "dkim_unchecked": "Verify this message with an independently trusted DKIM key.",
    "dkim_temporary_error": "Obtain a conclusive DKIM verifier result for this message.",
    "classical_kex_negotiated": "Review hybrid key exchange support on this SMTP route.",
}


def _coverage_action(reasons: set[str], exchange: AxisStatus) -> str:
    actions = _COVERAGE_ACTIONS if "email_local" in reasons else _PROVIDER_ACTIONS
    for code, action in actions.items():
        if code in reasons:
            return action
    if exchange is AxisStatus.UNKNOWN:
        return "Supply a saved SMTP session with TLS version, cipher and group."
    if reasons.intersection({"smtp_certificate_unchecked", "smtp_certificate_unknown"}):
        return "Collect the SMTP peer certificate check for this hop."
    if "dkim_unexamined" in reasons:
        return "Supply a DKIM examination for the delivered message."
    return "Compare the saved delivery with independent records for other mail routes."


def _next_action(reasons: set[str], exchange: AxisStatus) -> tuple[HygieneStatus, str]:
    """Prefer an observed local issue to gaps in coverage or provider evidence."""
    for code, action in (_TRANSPORT_ISSUES | _ROUTE_ISSUES | _MESSAGE_ISSUES).items():
        if code in reasons:
            return HygieneStatus.ACTION_NEEDED, action
    return HygieneStatus.UNKNOWN, _coverage_action(reasons, exchange)


def _display(
    result: ScanResult, protection: str, risk: str, action: str, hygiene: HygieneStatus
) -> InterpretationDisplay:
    summary = f"{protection} Domain readiness is unknown."
    hardening = (
        "A recorded issue needs review."
        if hygiene is HygieneStatus.ACTION_NEEDED
        else "Overall hygiene is unknown."
    )
    evaluation = PostureEvaluation(
        summary=summary,
        hndl_risk=risk,
        protection=protection,
        hardening=hardening,
        recommended_action=action,
        observed_facts=(
            *observed_email_facts(result),
            "End-to-end message encryption, downgrade resistance and other routes are unknown.",
        ),
    )
    return InterpretationDisplay(
        overall_status=summary,
        quantum_protection=protection,
        future_quantum_risk=risk,
        current_hygiene=hardening,
        evaluation=evaluation,
    )


def assess_email_posture(result: ScanResult) -> ScanInterpretation:
    """Interpret saved evidence independently of scores, inventory rollups and decoration."""
    result = result.model_copy(update={"evidence": scoped_observations(result.evidence)})
    reasons = _reasons(result)
    axes = _axes(reasons)
    exposure, risk = _exposure(axes, reasons)
    hygiene, action = _next_action(reasons, axes.key_exchange)
    display = _display(result, _protection(axes, reasons), risk, action, hygiene)
    return ScanInterpretation(
        effective=Readiness.UNKNOWN,
        headline=display.overall_status,
        recommended_action=action,
        display=display,
        hndl_exposure=exposure,
        hygiene_status=hygiene,
        axes=axes,
        reason_codes=tuple(sorted(reasons)),
        evidence_refs=tuple(
            item.id for item in result.evidence if item.email is not None or item.dns is not None
        ),
        policy_id=POLICY_ID,
        policy_version=POLICY_VERSION,
    )
