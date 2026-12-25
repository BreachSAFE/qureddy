# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Imported email evidence → attributed observations for the canonical evaluation.

A receiver result belongs to one message. A route belongs to one MX. Provider
measurements retain their own domain, dates and filters even in a mixed report.
"""

from __future__ import annotations

from decimal import Decimal
from typing import TYPE_CHECKING

from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.scanners.email.coverage import postmaster_description

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.email import DailyRate
    from qureddy.core.email_policy import MailPolicy, MailRoute, MailSession
    from qureddy.core.models import Evidence, ScanResult

# The source can contain hundreds of dates for many series. Keep all the
# measurements in the evidence, without expanding an unbounded summary.
_RATE_PREVIEW = 8


def _status(value: str | None) -> str:
    return value or "unknown"


def _observed(value: bool | None) -> str:
    return {True: "yes", False: "no", None: "unknown"}[value]


def _policy_facts(policy: MailPolicy) -> Iterator[str]:
    """Publication, authentication and handling are independent claims."""
    if policy.dmarc:
        scope = policy.policy_domain or "domain unspecified"
        yield f"Published DMARC p={policy.dmarc} ({scope})."
    if policy.spf:
        yield "An SPF record was supplied."
    if policy.authserv_id:
        yield (
            f"Receiver {policy.authserv_id} at {policy.observed_at} reported "
            f"DMARC {_status(policy.receiver_dmarc)}, "
            f"SPF {_status(policy.receiver_spf)} and "
            f"disposition {_status(policy.receiver_disposition)}."
        )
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


def _session_facts(item: Evidence, session: MailSession) -> Iterator[str]:
    """Only the canonical negotiation can identify an exchange."""
    yield f"Saved SMTP session at {session.utc}. {session.outcome_label}."
    if session.has_negotiation and item.negotiated_group:
        level = item.nist_quantum_security_level
        label = f"NIST level {level}" if level is not None else "unclassified"
        yield f"Negotiated group {item.negotiated_group} ({label})."
    check = _status(session.certificate_validation)
    yield f"SMTP peer certificate validation {check}."
    yield from _extension_facts(session)


def _extension_facts(session: MailSession) -> Iterator[str]:
    if session.starttls_advertised is not None:
        yield f"STARTTLS advertised {_observed(session.starttls_advertised)}."
    if session.requiretls_advertised is not None:
        phase = session.requiretls_phase or "phase unknown"
        yield f"REQUIRETLS advertised {_observed(session.requiretls_advertised)} ({phase})."
    if session.requiretls_requested is not None:
        yield f"Message REQUIRETLS requested {_observed(session.requiretls_requested)}."


def _delivery_facts(item: Evidence, delivery: DeliveryContext) -> Iterator[str]:
    if delivery.dkim_examination == "unexamined":
        yield "No DKIM examination supplied."
    elif delivery.dkim_examination == "unsigned":
        yield "The examined message was unsigned."
    if delivery.transport:
        yield from _session_facts(item, delivery.transport)
    else:
        yield "No SMTP session supplied."
    if delivery.policy:
        yield from _policy_facts(delivery.policy)
    if delivery.route:
        yield from _route_facts(delivery.route)


def _provider_facts(
    report: PostmasterReport, coverage: tuple[CoverageReceipt, ...]
) -> Iterator[str]:
    yield f"Postmaster v2 for {report.domain}. {postmaster_description(report, coverage)}"
    if report.parent_only:
        yield f"Compliance covers only parent {report.parent_only}. No child compliance result."
    yield from _rate_facts(report.daily or ())
    yield (
        "Provider aggregates cannot establish the TLS version, negotiated group, "
        "peer identity, signing key or DKIM verification for one message."
    )


def _rate_facts(rows: tuple[DailyRate, ...]) -> Iterator[str]:
    """Use exact fractions for display so a small nonzero rate cannot round to zero."""
    rates = sorted(rows, key=lambda row: (row.day, row.series))
    for row in rates[:_RATE_PREVIEW]:
        percent = format((Decimal(str(row.rate)) * 100).normalize(), "f")
        metric = f"{row.kind} {row.filter}".rstrip()
        yield f"Postmaster {row.day} {metric} measured {percent}%."
    if len(rates) > _RATE_PREVIEW:
        yield f"See Postmaster evidence for all {len(rates)} daily rates."


def _signature_fact(item: Evidence, data: DKIMSignature, policy: str) -> str:
    method = "Classical DKIM" if item.nist_quantum_security_level == 0 else "DKIM"
    return (
        f"{method} {data.signature_algorithm} for {data.domain} ({data.selector}). "
        f"{item.source} — {data.result_label(item.source)}. "
        f"Method and key policy {policy}."
    )


def _signature_policies(result: ScanResult) -> dict[str, str]:
    return {
        ref: finding.dkim.policy
        for finding in result.findings
        if finding.dkim
        for ref in finding.evidence_ids
    }


def observed_email_facts(result: ScanResult) -> tuple[str, ...]:
    """Preserve the source and scope of each fact, including coverage without findings."""
    policies = _signature_policies(result)
    facts: list[str] = []
    for item in result.evidence:
        data = item.email
        if isinstance(data, DeliveryContext):
            facts.extend(_delivery_facts(item, data))
        elif isinstance(data, DKIMSignature):
            facts.append(_signature_fact(item, data, policies.get(item.id, "unknown")))
        elif isinstance(data, PostmasterReport):
            facts.extend(_provider_facts(data, result.coverage))
    return tuple(facts)
