# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Original-message observations → explicit chain and MIME findings without score credit."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

from qureddy.core.models import Confidence, Finding, Readiness, Severity
from qureddy.core.rules import rule_text
from qureddy.scanners.email.trace import trace_summary

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from qureddy.core.email_arc import ARCObservation
    from qureddy.core.email_policy import DeliveryContext, MessageFormatIssue
    from qureddy.core.models import Evidence


_CONTENT = {
    "smime_signed": "S/MIME signed data",
    "smime_encrypted": "S/MIME encrypted data",
    "smime_opaque": "S/MIME opaque CMS",
    "openpgp_signed": "OpenPGP signed data",
    "openpgp_encrypted": "OpenPGP encrypted data",
}


_FORMATS: dict[MessageFormatIssue, tuple[str, str, Severity]] = {
    "missing_from": (
        "Missing From header",
        "No author identity. Export the complete original message with its From header.",
        Severity.MEDIUM,
    ),
    "invalid_from": (
        "Invalid or ambiguous From",
        "A single author mailbox could not be established. Check the original From fields.",
        Severity.MEDIUM,
    ),
    "nul_header": (
        "NUL in message headers",
        "Original bytes retained. Author and DKIM verification withheld. Obtain an intact message.",
        Severity.MEDIUM,
    ),
    "malformed_dkim": (
        "Malformed DKIM signature",
        "A DKIM header has missing or unsupported parameters or invalid encoding. Other signatures are assessed independently.",
        Severity.MEDIUM,
    ),
    "binary_body": (
        "Binary message content",
        "The outer message declares binary data or carries a binary marker. File content and transfer negotiation unverified.",
        Severity.INFO,
    ),
    "long_header": (
        "Overlong header line",
        "A physical header line exceeds 998 octets excluding CRLF. Fold long fields before signing (RFC 6532 §3.4).",
        Severity.LOW,
    ),
}


def _finding(
    row: Evidence,
    kind: str,
    title: str,
    detail: str,
    severity: Severity,
    *supporting: str,
    algorithm: str | None = None,
    primitive: str | None = None,
    key_size: int | None = None,
    remediation: str | None = None,
) -> Finding:
    return Finding(
        id=kind,
        asset_id=row.asset_id,
        evidence_ids=(row.id, *supporting),
        rule_id=kind.rpartition(".")[0],
        finding_type=kind,
        title=title,
        description=detail,
        severity=severity,
        remediation=remediation,
        confidence=Confidence.MEDIUM,
        readiness=Readiness.UNKNOWN,
        protocol="email",
        algorithm=algorithm,
        primitive=primitive,
        key_size=key_size,
    )


def message_findings(
    context: DeliveryContext, row: Evidence, key_ids: Mapping[str, str]
) -> Iterator[Finding]:
    """An ARC verification result establishes neither signer trust nor author alignment."""
    for issue in context.format_issues:
        yield _finding(row, f"email.format.{issue}", *_FORMATS[issue])
    if context.received_protocols:
        yield _finding(
            row,
            "email.received.declared",
            rule_text("email.received", "title"),
            trace_summary(context.received_protocols),
            Severity.INFO,
        )
    if arc := context.arc:
        yield _arc_finding(row, arc, key_ids)
    if context.content_protection:
        yield _mime_finding(row, context.content_protection, context.declared_mime_digest)


def _arc_finding(row: Evidence, arc: ARCObservation, key_ids: Mapping[str, str]) -> Finding:
    """Keep one chain verdict with the latest AMS and all seals as verification scope."""
    verdict = "invalid" if arc.structure == "invalid" else arc.verification
    severity = Severity.MEDIUM if verdict in {"invalid", "fail"} else Severity.INFO
    detail = (
        f"{arc.sets} ARC sets. Structure {arc.structure}. "
        f"Key verification {arc.verification}. {rule_text('email.arc', 'description')}"
    )
    if arc.signatures:
        detail += _arc_methods(arc)
    if arc.reason:
        detail += f" Reason {arc.reason.replace('_', ' ')}."
    refs = (key_ids[name] for name in arc.owners if name in key_ids)
    return _finding(
        row,
        f"email.arc.{verdict}",
        f"{rule_text('email.arc', 'title')} · {verdict}",
        detail,
        severity,
        *refs,
        algorithm=arc.algorithm,
        primitive="signature" if arc.signatures else None,
        key_size=arc.key_bits,
    )


def _arc_methods(arc: ARCObservation) -> str:
    """Display distinct declared algorithms even when the chain has no single method."""
    methods = sorted({sig.algorithm or "unknown" for sig in arc.signatures})
    detail = f" Declared methods {', '.join(methods)}."
    if arc.key_bits:
        detail += f" Latest AMS and seal keys {arc.key_bits} bits."
    return detail


def _mime_finding(row: Evidence, kind: str, digest: str | None) -> Finding:
    label = _CONTENT[kind]
    rule = "email.mime"
    remediation = None
    if digest:
        legacy = partial(rule_text, rule, outcome="legacy_digest")
        title = legacy("title", content=label, digest=digest)
        reference = "RFC 6151 §2" if digest == "MD5" else "RFC 8551 §2.1"
        if kind == "openpgp_signed":
            reference = "RFC 9580 §9.5"
        detail = legacy("description", digest=digest, reference=reference)
        remediation = legacy("remediation")
        severity = Severity.MEDIUM
    else:
        title = rule_text(rule, "title", content=label)
        detail = rule_text(rule, "description", content=label)
        severity = Severity.INFO
    return _finding(row, f"{rule}.{kind}", title, detail, severity, remediation=remediation)
