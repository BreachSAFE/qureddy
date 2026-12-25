# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical email observations → Rich4 tables. No revalidation or acquisition."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.output.rich4.tables import field_table

if TYPE_CHECKING:
    from collections.abc import Iterator

    from rich.table import Table

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.email_policy import MailPolicy, MailSession
    from qureddy.core.models import ScanResult


def _delivery(
    sig: DKIMSignature, assessment: DKIMAssessment | None, source: str, *, detail: bool
) -> Iterator[Table]:
    """Distinguish a declaration in a header from a producer verdict."""
    unchecked = sig.verdict == "unchecked"
    key = sig.public_key
    rows: list[tuple[str, object]] = [
        ("Verification", sig.result_label(source)),
        ("DKIM policy", assessment.explanation if assessment else "Unknown"),
        ("Declared signer" if unchecked else "Signed by", f"{sig.domain}  /  {sig.selector}"),
        ("From domain", sig.from_domain),
        ("Exact match", sig.from_domain_match),
        ("Signature", sig.signature_algorithm),
        ("Public key", f"{key.algorithm}-{key.bits}" if key else "Unavailable"),
        ("Key SHA-256", key.spki_sha256 if key else None),
        ("Declared headers" if unchecked else "Signed headers", ", ".join(sig.signed_headers)),
        ("Canonicalization", sig.canonicalization),
        (
            "Declared coverage" if unchecked else "Body coverage",
            "Full canonicalized body"
            if sig.body_length_limit is None
            else f"{sig.body_length_limit} bytes",
        ),
    ]
    if detail:
        rows.extend(_signature_detail(sig))
    yield field_table(source, rows)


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
    return [
        ("Observed", session.utc),
        ("Transport", session.outcome_label),
        ("Recorded version", None if session.has_negotiation else session.tls),
        ("Recorded cipher", None if session.has_negotiation else session.cipher),
        ("Key exchange" if session.has_negotiation else "Recorded group", session.group),
        ("Client IP", session.client_ip),
        ("Receiver IP", session.receiver_ip),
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
    if detail:
        rows.append(("Source run", item.run_id))
    if session := item.transport:
        rows.extend(_transport_rows(session))
    if policy := item.policy:
        rows.extend(_policy_rows(policy))
    if route := item.route:
        rows.extend(
            (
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
            )
        )
    if contacts := item.contacts:
        rows.extend(
            (
                ("DMARC reports", ", ".join(contacts.dmarc_reports) or None),
                ("TLS reports", ", ".join(contacts.tls_reports) or None),
                ("Administrator", "Unknown"),
            )
        )
    return field_table(
        "Saved delivery and published policy", ((k, v) for k, v in rows if v is not None)
    )


def _policy_rows(policy: MailPolicy) -> list[tuple[str, object]]:
    """Keep the receiver-reported action independent of the published p tag."""
    rows: list[tuple[str, object]] = []
    tags = {
        "p": policy.dmarc,
        "adkim": policy.adkim,
        "aspf": policy.aspf,
        "sp": policy.sp,
        "np": policy.np,
        "psd": policy.psd,
        "t": policy.t,
    }
    rows.extend(
        (
            ("SPF policy", policy.spf),
            ("DMARC policy", "  ".join(f"{k}={v}" for k, v in tags.items() if v) or None),
            ("Policy domain", policy.policy_domain),
            ("Organizational domain", policy.organizational_domain),
            ("Receiver source", policy.authserv_id),
            ("Receiver observation", policy.observed_at),
            ("Receiver SPF", policy.receiver_spf or "Unknown"),
            ("SPF identity", policy.spf_identity),
            ("SPF domain", policy.spf_domain),
            ("Receiver DMARC", policy.receiver_dmarc or "Unknown"),
            ("Receiver disposition", policy.receiver_disposition),
        )
    )
    return rows


def email_tables(result: ScanResult, *, detail: bool) -> Iterator[Table]:
    """Keep aggregate rates out of the message verification panel."""
    assessments = {
        ref: finding.dkim
        for finding in result.findings
        if finding.dkim is not None
        for ref in finding.evidence_ids
    }
    for evidence in result.evidence:
        data = evidence.email
        if isinstance(data, DKIMSignature):
            yield from _delivery(data, assessments.get(evidence.id), evidence.source, detail=detail)
        elif isinstance(data, DeliveryContext):
            yield _session(data, detail=detail)
        elif isinstance(data, PostmasterReport):
            yield _postmaster_table(data)


def _postmaster_table(data: PostmasterReport) -> Table:
    rows: list[tuple[str, object]] = [("Domain", data.domain)]
    if data.parent_only:
        rows.append(("Parent only", data.parent_only))
    if data.query:
        rows.append(("Requested days", len(data.query.dates)))
        rows.append(("Missing measurements", data.missing))
    rows.extend(sorted((data.compliance or {}).items()))
    for kind, verdict in sorted(data.verdicts.items()):
        label = kind.replace("_", " ").capitalize()
        status = verdict.status or "Status missing"
        detail = f"{status} · {verdict.reason}" if verdict.reason else status
        rows.append((f"{label} verdict", detail))
    rows.extend((str(v.day), f"{v.kind} {v.filter}  {v.rate:.2%}") for v in data.daily or ())
    return field_table("Google Postmaster Tools v2 · imported domain data", rows)
