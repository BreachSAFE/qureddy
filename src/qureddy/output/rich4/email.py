# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical email observations → Rich4 tables. No revalidation or acquisition."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.output.rich4.email_domain import dns_observations
from qureddy.output.rich4.index import short_identifier
from qureddy.output.rich4.tables import field_table
from qureddy.scanners.email.posture_facts import _rate_percent, signature_body_scope

if TYPE_CHECKING:
    from collections.abc import Iterator

    from rich.table import Table

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.email_policy import MailPolicy, MailRoute, MailSession, ReportDestinations
    from qureddy.core.models import ScanResult


def _delivery(
    sig: DKIMSignature, assessment: DKIMAssessment | None, source: str, *, detail: bool
) -> Table:
    """Distinguish a declaration in a header from a producer verdict."""
    signer, headers = (
        ("Signed by", "Signed headers")
        if sig.verdict == "pass"
        else ("Declared signer", "Declared headers")
    )
    key = sig.public_key
    rows: list[tuple[str, object]] = [
        ("Verification", sig.result_label(source)),
        ("DKIM policy", assessment.explanation if assessment else "Unknown"),
        (signer, f"{sig.domain}  /  {sig.selector}"),
        ("From domain", sig.from_domain),
        ("Exact match", sig.from_domain_match),
        ("Signature", sig.signature_algorithm),
        ("Public key", f"{key.algorithm}-{key.bits}" if key else "Unavailable"),
        ("Key SHA-256", key.spki_sha256 if key else None),
        (headers, ", ".join(sig.signed_headers)),
        ("Canonicalization", sig.canonicalization),
        ("Message body", signature_body_scope(sig, assessment)),
    ]
    if detail:
        rows.extend(_signature_detail(sig))
    return field_table(source, rows)


def _signature_detail(sig: DKIMSignature) -> list[tuple[str, object]]:
    """Display identity digests only in the verbose view."""
    return [
        ("Verifier", sig.verifier),
        ("Verified at", sig.verified_at),
        ("Key owner", sig.public_key.owner if sig.public_key else None),
        ("Signed at", sig.signed_at),
        ("Signature expires", sig.expires_at or "No x= tag"),
        ("Message SHA-256", sig.message_sha256),
        ("Signature SHA-256", sig.signature_sha256),
    ]


def _transport_rows(session: MailSession) -> list[tuple[str, object]]:
    """Label partial inputs as producer records, without asserting a negotiated group."""
    if session.has_negotiation:
        version, cipher, group_label = None, None, "Key exchange"
    else:
        version, cipher, group_label = session.tls, session.cipher, "Recorded group"
    return [
        ("Observed", session.utc),
        ("Transport", session.outcome_label),
        ("Recorded version", version),
        ("Recorded cipher", cipher),
        (group_label, session.group),
        ("Client IP", session.client_ip),
        ("Client port", session.client_port),
        ("Receiver IP", session.receiver_ip),
        ("Receiver port", session.receiver_port),
        ("Connector direction", session.direction),
        ("Public sender IP", "Unknown"),
        ("SMTP role", session.role),
        ("TLS mode", session.mode),
        ("Receiver host", session.receiver_host),
        ("Certificate check", session.certificate_validation),
        ("Certificate validator", session.certificate_validator),
        ("Certificate checked at", session.certificate_validated_at),
        ("STARTTLS offered", session.starttls_advertised),
        ("REQUIRETLS offered", session.requiretls_advertised),
        (
            "REQUIRETLS phase",
            session.requiretls_phase or "Unspecified"
            if session.requiretls_advertised is not None
            else None,
        ),
        ("REQUIRETLS requested", session.requiretls_requested),
    ]


def _session(item: DeliveryContext, *, detail: bool) -> Table:
    """Keep the delivery, policy and contact fields independent."""
    rows: list[tuple[str, object]] = [("Author domain", item.author_domain)]
    if item.source:
        rows.append(("Receipt source", item.source))
    if detail:
        rows.append(("Source run", item.run_id))
    if session := item.transport:
        rows.extend(_transport_rows(session))
    if policy := item.policy:
        rows.extend(_policy_rows(policy))
    if route := item.route:
        rows.extend(_route_rows(route))
    if contacts := item.contacts:
        rows.extend(_contact_rows(contacts))
    return field_table(
        "Saved delivery and published policy", ((k, v) for k, v in rows if v is not None)
    )


def _route_rows(route: MailRoute) -> list[tuple[str, object]]:
    """Show observations for the recorded delivery route."""
    return [
        ("Route observed", route.observed_at),
        ("Recipient domain", route.recipient_domain),
        ("MX", route.mx),
        ("MTA-STS ID", route.sts_id),
        ("Policy retrieval", route.sts_fetch),
        ("MTA-STS mode", route.sts_mode),
        ("Max age (s)", route.sts_max_age),
        ("MX matches policy", route.sts_mx_match),
        ("DNSSEC", route.dnssec),
        ("TLSA association", route.tlsa),
    ]


def _contact_rows(contacts: ReportDestinations) -> list[tuple[str, object]]:
    """A reporting address cannot identify the administrator."""
    return [
        ("DMARC reports", ", ".join(contacts.dmarc_reports) or None),
        ("TLS reports", ", ".join(contacts.tls_reports) or None),
        ("Administrator", "Unknown"),
    ]


def _dmarc_tags(policy: MailPolicy) -> str | None:
    """Display only the explicitly supplied policy tags."""
    tags = {
        "p": policy.dmarc,
        "adkim": policy.adkim,
        "aspf": policy.aspf,
        "sp": policy.sp,
        "np": policy.np,
        "psd": policy.psd,
        "t": policy.t,
    }
    return "  ".join(f"{k}={v}" for k, v in tags.items() if v) or None


def _policy_rows(policy: MailPolicy) -> list[tuple[str, object]]:
    """Keep the receiver-reported action independent of the published p tag."""
    return [
        ("SPF policy", policy.spf),
        ("DMARC policy", _dmarc_tags(policy)),
        ("Policy domain", policy.policy_domain),
        ("Organizational domain", policy.organizational_domain),
        ("Receiver source", policy.authserv_id),
        ("Receiver observation", policy.observed_at),
        ("Receiver SPF", policy.receiver_spf or "Unknown"),
        ("SPF identity", policy.spf_identity),
        ("SPF domain", policy.spf_domain),
        ("Receiver DKIM", policy.receiver_dkim),
        ("Reported signer", policy.receiver_signer),
        ("Receiver DMARC", policy.receiver_dmarc or "Unknown"),
        ("Receiver action", policy.receiver_action),
        ("Composite authentication", policy.receiver_compauth),
        ("Composite reason", policy.receiver_compauth_reason),
        ("Receiver disposition", policy.receiver_disposition),
    ]


def email_tables(result: ScanResult, *, detail: bool) -> Iterator[Table]:
    """Keep aggregate rates out of the message verification panel."""
    if result.target.scheme == "email" and any(item.dns for item in result.evidence):
        yield dns_observations(result, detail=detail)
    if result.summary.delivery_scores:
        yield _delivery_scores(result)
    assessments = result.dkim_by_evidence()
    for evidence in result.evidence:
        data = evidence.email
        if isinstance(data, DKIMSignature):
            yield _delivery(data, assessments.get(evidence.id), evidence.source, detail=detail)
        elif isinstance(data, DeliveryContext) and not data.unbound_message:
            yield _session(data, detail=detail)
        elif isinstance(data, PostmasterReport):
            yield _postmaster_table(data)


def _delivery_scores(result: ScanResult) -> Table:
    """Display each upstream decision with its evidence ID, including ungraded scopes."""
    rows = []
    for identifier, score in sorted(result.summary.delivery_scores.items()):
        grade = f"{score.score} ({score.rating.value})" if score.rating else "No numeric grade"
        rows.append((short_identifier(identifier), f"{grade} · {score.scope} · {score.status}"))
    return field_table("Delivery QuScores", rows)


def _verdict_rows(data: PostmasterReport) -> Iterator[tuple[str, object]]:
    """Preserve provider verdicts separately from similarly named requirements."""
    for kind, verdict in sorted(data.verdicts.items()):
        label = kind.replace("_", " ").capitalize()
        status = verdict.status or "Status missing"
        detail = f"{status} · {verdict.reason}" if verdict.reason else status
        yield f"{label} verdict", detail


def _postmaster_table(data: PostmasterReport) -> Table:
    rows: list[tuple[str, object]] = [("Domain", data.domain)]
    if data.parent_only:
        rows.append(("Parent only", data.parent_only))
    if data.query:
        rows.extend(
            (("Requested days", len(data.query.dates)), ("Missing measurements", data.missing))
        )
    rows.extend(sorted((data.compliance or {}).items()))
    rows.extend(_verdict_rows(data))
    rows.extend(
        (str(v.day), f"{v.kind} {v.filter}  {_rate_percent(v.rate)}") for v in data.daily or ()
    )
    return field_table("Google Postmaster Tools v2 · imported domain data", rows)
