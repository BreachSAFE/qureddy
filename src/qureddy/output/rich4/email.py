# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical email observations → Rich4 tables. No revalidation or acquisition."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import MailDelivery, PostmasterReport
from qureddy.output.rich4.tables import field_table

if TYPE_CHECKING:
    from collections.abc import Iterator

    from rich.table import Table

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.models import ScanResult


def _delivery(
    item: MailDelivery, assessment: DKIMAssessment | None, *, detail: bool
) -> Iterator[Table]:
    """The producer verified the message. This CLI has only its receipt."""
    sig = item.dkim
    key = sig.public_key
    rows: list[tuple[str, object]] = [
        ("Saved verifier", "Reported success" if sig.verified else "Reported failure"),
        ("DKIM policy", assessment.explanation if assessment else "Unknown"),
        ("Signed by", f"{sig.domain}  /  {sig.selector}"),
        ("From domain", sig.from_domain),
        ("Exact match", sig.from_domain_match),
        ("Signature", sig.signature_algorithm),
        ("Public key", f"{key.algorithm}-{key.bits}"),
        ("Key SHA-256", key.spki_sha256),
        ("Signed headers", ", ".join(sig.signed_headers)),
        ("Canonicalization", sig.canonicalization),
        (
            "Body coverage",
            "Full canonicalized body"
            if sig.body_length_limit is None
            else f"{sig.body_length_limit} bytes",
        ),
    ]
    if detail:
        rows.extend(
            [
                ("Source run", item.run_id),
                ("Key owner", key.owner),
                ("Signed at", sig.signed_at),
                ("Signature expires", sig.expires_at or "No x= tag"),
                ("Message SHA-256", sig.message_sha256),
                ("Signature SHA-256", sig.signature_sha256),
            ]
        )
    yield field_table("DKIM · imported verifier result", rows)
    yield _session(item)


def _session(item: MailDelivery) -> Table:
    """Scope the key exchange to the recorded SMTP session."""
    session = item.transport
    policy = item.policy
    return field_table(
        "SMTP session and published policy",
        (
            ("Observed", session.utc),
            ("Transport", f"{session.tls} · {session.cipher}"),
            ("Key exchange", session.group),
            ("Client IP", session.client_ip),
            ("Receiver IP", session.receiver_ip),
            ("Public sender IP", "Unknown"),
            ("SPF policy", policy.spf),
            ("DMARC policy", f"p={policy.dmarc}  adkim={policy.adkim}  aspf={policy.aspf}"),
            ("DMARC reports", ", ".join(item.contacts.dmarc_reports) or None),
            ("TLS reports", ", ".join(item.contacts.tls_reports) or None),
            ("Administrator", "Unknown"),
            ("Receiver verdicts", "No independent SPF or DMARC results"),
        ),
    )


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
        if isinstance(data, MailDelivery):
            yield from _delivery(data, assessments.get(evidence.id), detail=detail)
        elif isinstance(data, PostmasterReport):
            rows: list[tuple[str, object]] = [("Domain", data.domain)]
            rows.extend(sorted((data.compliance or {}).items()))
            rows.extend(
                (str(v.day), f"{v.kind} {v.filter}  {v.rate:.2%}") for v in data.daily or ()
            )
            yield field_table("Google Postmaster Tools v2 · imported domain data", rows)
