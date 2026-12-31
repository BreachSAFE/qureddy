# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Imported email evidence → attributed observations for findings and evaluation.

A receiver result belongs to one message. A route belongs to one MX. Provider
measurements retain their own domain, dates and filters even in a mixed report.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.dns import response_for
from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_policy_score import policy_coverage
from qureddy.core.email_scope import has_bound_negotiation, has_null_mx, signature_body_scope
from qureddy.core.email_transport import transport_alerts
from qureddy.scanners.common.dns_evidence import dnssec_coverage_fact
from qureddy.scanners.email.coverage import postmaster_description

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.email import DKIMAssessment
    from qureddy.core.email_policy import MailPolicy, MailRoute, MailSession
    from qureddy.core.models import Evidence, ScanResult

# The source can contain hundreds of dates for many series. Keep all the
# measurements in the evidence, without expanding an unbounded summary.
_RATE_PREVIEW = 8
SMTP_NOT_ASSESSED = "SMTP transport · Not assessed"


def _status(value: str | None) -> str:
    return value or "unknown"


def _observed(value: bool | None) -> str:
    return {True: "yes", False: "no", None: "unknown"}[value]


def receiver_authentication_facts(policy: MailPolicy) -> Iterator[str]:
    """Attribute additional receiver outcomes independently of DMARC disposition."""
    if policy.receiver_dkim:
        yield f"Receiver DKIM {policy.receiver_dkim}, signer {_status(policy.receiver_signer)}."
    if policy.receiver_compauth:
        yield (
            f"Composite authentication {policy.receiver_compauth}, "
            f"reason {_status(policy.receiver_compauth_reason)}."
        )
    if policy.receiver_action:
        yield f"Reported action {policy.receiver_action}."


def _policy_facts(policy: MailPolicy | None) -> Iterator[str]:
    """Publication, authentication and handling are independent claims."""
    if policy and policy.dmarc:
        scope = policy.policy_domain or "domain unspecified"
        yield f"Published DMARC p={policy.dmarc} ({scope})."
    if policy and policy.spf:
        yield "An SPF record was supplied."
    if policy and policy.authserv_id and policy.observed_at:
        yield (
            f"Receiver {policy.authserv_id} at {policy.observed_at} reported "
            f"DMARC {_status(policy.receiver_dmarc)}, "
            f"SPF {_status(policy.receiver_spf)} and "
            f"disposition {_status(policy.receiver_disposition)}."
        )
        yield from receiver_authentication_facts(policy)
        if policy.receiver_spf:
            yield f"Receiver SPF checked {policy.spf_identity} for {policy.spf_domain}."
    else:
        yield "Receiver authentication and disposition are unknown."


def _route_facts(route: MailRoute) -> Iterator[str]:
    """An indicator alone establishes neither policy applicability nor enforcement."""
    yield f"MX {route.mx} for {route.recipient_domain} at {route.observed_at}."
    if route.sts_id:
        yield "An MTA-STS indicator was supplied."
    yield (
        f"MTA-STS retrieval {_status(route.sts_fetch)}, mode {_status(route.sts_mode)}, "
        f"MX match {_observed(route.sts_mx_match)}. Enforcement is unknown."
    )
    yield f"DNSSEC {_status(route.dnssec)}, TLSA {_status(route.tlsa)}."


def _hybrid_components(item: Evidence, group: str) -> str | None:
    """Decompose only an exact registered group with two independently classified parts."""
    registered = any(
        identifier.namespace == "iana" and identifier.value == group.casefold()
        for identifier in item.protocol_identifiers
    )
    if not registered:
        return None
    profile = classify_key_exchange(group)
    if not profile or not profile.is_hybrid or not profile.parameter_set_identifier:
        return None
    parameter = profile.parameter_set_identifier
    suffix = parameter.replace("-", "").casefold()
    classical = group.casefold().removesuffix(suffix)
    curve = classify_key_exchange(classical)
    if not curve or not curve.curve:
        return None
    return (
        f"Hybrid components {group[: len(classical)]} (classical) and {parameter} (post-quantum)."
    )


def _negotiation_facts(item: Evidence) -> Iterator[str]:
    yield f"SMTP negotiated {item.protocol_version} with cipher {item.cipher_suite}."
    if not (group := item.negotiated_group):
        yield "The negotiated key exchange group is unreported."
        return
    level = item.nist_quantum_security_level
    label = f"NIST level {level}" if level is not None else "unclassified"
    yield f"Negotiated group {group} ({label})."
    if components := _hybrid_components(item, group):
        yield components


def _session_facts(item: Evidence, session: MailSession) -> Iterator[str]:
    """Only the canonical negotiation can identify an exchange."""
    if has_bound_negotiation(item):
        yield from _negotiation_facts(item)
    elif session.has_negotiation:
        yield "SMTP negotiation differs from the saved session. Exchange unconfirmed."
    else:
        yield f"SMTP session outcome. {session.outcome_label}."
        if session.tls:
            yield f"Reported version {session.tls} without a complete negotiation."
        if session.cipher:
            yield f"Reported cipher {session.cipher} without a complete negotiation."

    check = _status(session.certificate_validation)
    yield f"SMTP peer certificate validation {check}. Session recorded at {session.utc}."
    yield from transport_alerts(session).values()
    yield from _extension_facts(session)


def _extension_facts(session: MailSession) -> Iterator[str]:
    if session.starttls_advertised is not None:
        yield f"STARTTLS advertised {_observed(session.starttls_advertised)}."
    if session.requiretls_advertised is not None:
        phase = session.requiretls_phase or "phase unknown"
        yield f"REQUIRETLS advertised {_observed(session.requiretls_advertised)} ({phase})."
    if session.requiretls_requested is not None:
        yield f"Message REQUIRETLS requested {_observed(session.requiretls_requested)}."


def _dkim_examination_facts(delivery: DeliveryContext) -> Iterator[str]:
    """A receiver verdict and a local examination are independent observations."""
    if delivery.dkim_examination == "unexamined":
        if delivery.policy and delivery.policy.receiver_dkim:
            yield "Local DKIM verification was not performed."
        else:
            yield "No DKIM examination supplied."
    elif delivery.dkim_examination == "unsigned":
        yield "The examined message was unsigned."


def _delivery_facts(
    item: Evidence, delivery: DeliveryContext, *, report_missing_session: bool
) -> Iterator[str]:
    if delivery.message_sha256 or delivery.author_domain:
        yield from _dkim_examination_facts(delivery)
    if delivery.transport:
        yield from _session_facts(item, delivery.transport)
    elif report_missing_session:
        yield "No SMTP session supplied."
    # A message with no policy block still has an unknown receiver verdict (#1645).
    if delivery.policy or delivery.message_sha256:
        yield from _policy_facts(delivery.policy)
    if delivery.route:
        yield from _route_facts(delivery.route)


def _provider_facts(
    report: PostmasterReport, coverage: tuple[CoverageReceipt, ...]
) -> Iterator[str]:
    yield f"Postmaster v2 for {report.domain}. {postmaster_description(report, coverage)}"
    if report.parent_only:
        yield f"Compliance covers only parent {report.parent_only}. No child compliance result."
    yield from postmaster_rate_facts(report)
    yield (
        "Provider aggregates cannot establish the TLS version, negotiated group, "
        "peer identity, signing key or DKIM verification for one message."
    )


def postmaster_rate_facts(report: PostmasterReport) -> Iterator[str]:
    """Preview only measured rows so an absent rate never appears as a measured zero."""
    rates = sorted(report.daily or (), key=lambda row: (row.day, row.series))
    for row in rates[:_RATE_PREVIEW]:
        metric = f"{row.kind} {row.filter}".rstrip()
        yield f"Postmaster {row.day} {metric} measured {row.percent}."
    if len(rates) > _RATE_PREVIEW:
        yield f"See Postmaster evidence for all {len(rates)} daily rates."


def _signature_fact(item: Evidence, sig: DKIMSignature, assessment: DKIMAssessment | None) -> str:
    method = "Classical DKIM" if item.nist_quantum_security_level == 0 else "DKIM"
    key = sig.public_key
    size = f"{key.algorithm}-{key.bits}" if key else "key size unknown"
    policy = assessment.policy if assessment else "unknown"
    return (
        f"{method} {sig.signature_algorithm}, d={sig.domain}, s={sig.selector}, {size}. "
        f"{item.source} — {sig.result_label(item.source)}. "
        f"Method and key policy {policy}. {signature_body_scope(sig, assessment)} "
        f"From domain {sig.from_domain}, exact match {_observed(sig.from_domain_match)}. "
        "Signer authorization is unknown."
    )


def _hop_coverage(row: Evidence, session: MailSession) -> str:
    """Keep the peer result independent of the protocol recorded for the session."""
    if has_bound_negotiation(row):
        detail = f"{row.protocol_version} recorded"
    else:
        detail = "Negotiation unconfirmed" if session.has_negotiation else session.outcome_label
    return f"{detail} · peer check failed" if session.certificate_validation == "fail" else detail


def _recorded_sessions(result: ScanResult) -> list[tuple[Evidence, MailSession]]:
    """Only deliveries with actual session data can describe transport."""
    return [
        (row, row.email.transport)
        for row in result.evidence
        if isinstance(row.email, DeliveryContext) and row.email.transport
    ]


def _smtp_coverage(result: ScanResult) -> str:
    """A mail policy never supplies a negotiated session, even for a secure MX answer."""
    sessions = _recorded_sessions(result)
    if not sessions:
        if has_null_mx(result.findings):
            return "SMTP transport · Not applicable (Null MX)"
        return SMTP_NOT_ASSESSED
    if len(sessions) == 1:
        return f"SMTP transport · {_hop_coverage(*sessions[0])} · recorded route only"
    failures = sum(session.certificate_validation == "fail" for _, session in sessions)
    suffix = f" · failed peer checks {failures}" if failures else ""
    return f"SMTP transport · {len(sessions)} recorded sessions only{suffix}"


def _domain_facts(result: ScanResult) -> Iterator[str]:
    """Keep coverage on the shared evaluation for all consumers of the same ScanResult."""
    records = [item.dns for item in result.evidence if item.dns is not None]
    if records:
        yield policy_coverage(result.findings)
        yield dnssec_coverage_fact(records, result.coverage)
        yield _smtp_coverage(result)
        # With no recipient MX observation there is no applicable evidence
        # for a DANE finding. Explain this gap without fabricating a lookup.
        if response_for(records, result.target.host, "MX") is None:
            yield "DANE publication · Not assessed (no recipient MX observation)"


def _policy_only(result: ScanResult) -> bool:
    """Policy-only results have neither a message, a saved session nor provider facts."""
    return any(item.dns for item in result.evidence) and not any(
        isinstance(item.email, DeliveryContext | DKIMSignature | PostmasterReport)
        for item in result.evidence
    )


def assessment_headline(result: ScanResult, protection: str) -> str:
    """Identify the subject before describing any unmeasured parts of a delivery."""
    if _policy_only(result):
        return (
            f"Published email policy only. {protection} "
            "Message signatures unassessed. No combined domain grade."
        )
    if any(item.dns for item in result.evidence):
        return f"{protection} No combined domain grade."
    return f"{protection} Domain readiness is unknown."


def _smtp_reasons(result: ScanResult) -> Iterator[str]:
    """Only direct SMTP targets supply transport coverage reasons."""
    if result.target.port is not None:
        yield from (c.reason for c in result.coverage if c.collector == "SMTP" and c.reason)


def observed_email_facts(result: ScanResult) -> tuple[str, ...]:
    """Preserve the source and scope of each fact, including coverage without findings."""
    assessments = result.dkim_by_evidence()
    facts = list(_domain_facts(result))
    facts.extend(_smtp_reasons(result))
    # DNS coverage already reports a missing session for a single message.
    report_missing = not facts or len(result.assets) > 1
    for item in result.evidence:
        data = item.email
        if isinstance(data, DeliveryContext):
            facts.extend(_delivery_facts(item, data, report_missing_session=report_missing))
        elif isinstance(data, DKIMSignature):
            facts.append(_signature_fact(item, data, assessments.get(item.id)))
        elif isinstance(data, PostmasterReport):
            facts.extend(_provider_facts(data, result.coverage))
    if not _policy_only(result):
        facts.append(
            "End-to-end message encryption, downgrade resistance and other routes are unknown."
        )
    return tuple(facts)
