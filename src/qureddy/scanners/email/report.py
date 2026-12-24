# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved verifier receipt → domain-bound observations → canonical ScanResult.

Verification ran in the producer. Import never promotes one local session or
a domain statistic into a claim about all routes, messages or keys.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.email import EmailReceipt
from qureddy.core.errors import TargetParseError
from qureddy.core.ids import asset_id, canonicalize_scan_result, scan_id
from qureddy.core.models import (
    Asset,
    Confidence,
    EmailDomainTarget,
    Evidence,
    Finding,
    ObservationType,
    Readiness,
    ScanResult,
    ScanSummary,
    Severity,
)
from qureddy.core.nist_levels import nist_levels
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.rollup import scan_nist_quantum_security_levels

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from qureddy.core.email import DKIMSignature, MailDelivery

_MAX_BYTES = 4 * 1024 * 1024


def _read_receipt(path: Path, domain: str) -> EmailReceipt:
    """Fail closed on mismatched domains, especially for delegated DKIM signers."""
    source = path.resolve(strict=True)
    if not source.is_file():
        raise TargetParseError("expected a regular receipt file")
    with source.open("rb") as stream:
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise TargetParseError("receipt exceeds 4 MiB")
    receipt = EmailReceipt.model_validate_json(raw)
    if (receipt.postmaster and receipt.postmaster.domain != domain) or (
        receipt.local and receipt.local.dkim.domain != domain
    ):
        raise TargetParseError("domain mismatch")
    google = receipt.postmaster
    if receipt.local is None and (
        google is None or (google.daily is None and google.compliance is None)
    ):
        raise TargetParseError("no email evidence supplied")
    return receipt


def _coverage(receipt: EmailReceipt) -> Iterator[CoverageReceipt]:
    """Separate availability of verifier results, daily metrics and compliance."""
    status = CoverageState
    yield CoverageReceipt(
        collector="import",
        scope="Signed message and SMTP session",
        state=status.COMPLETE if receipt.local else status.NOT_RUN,
        reason="One saved delivery" if receipt.local else "No saved delivery",
    )
    google = receipt.postmaster
    for scope, rows in (
        ("Compliance", google.compliance if google else None),
        ("Daily rates", google.daily if google else None),
    ):
        if rows is None:
            state, reason = status.NOT_RUN, "No response supplied"
        elif scope == "Daily rates" and google and google.partial:
            state, reason = status.PARTIAL, "Additional pages available"
        elif not rows:
            state, reason = status.PARTIAL, "No measurements returned"
        else:
            state, reason = status.COMPLETE, "Supplied rows only"
        yield CoverageReceipt(collector="Postmaster v2", scope=scope, state=state, reason=reason)


def _observations(receipt: EmailReceipt, asset: Asset) -> Iterator[Evidence]:
    """Keep delivery and receiver aggregates separately attributable."""
    if local := receipt.local:
        sig = local.dkim
        yield Evidence(
            id="mail-delivery",
            asset_id=asset.id,
            protocol="email",
            evidence_type="email.dkim.signature",
            observation_type=ObservationType.OBSERVED,
            source="Imported DKIM verifier receipt",
            email=local,
            algorithm=sig.signature_algorithm,
            primitive="signature",
            key_bits=sig.public_key.bits,
        )
        # Feed the existing TLS projectors only the session actually observed.
        session = local.transport
        yield Evidence(
            id="mail-session",
            asset_id=asset.id,
            protocol="tls",
            evidence_type="tls.negotiation",
            observation_type=ObservationType.NEGOTIATED,
            source="Imported SMTP session",
            protocol_version=session.tls,
            cipher_suite=session.cipher,
            negotiated_group=session.group,
            notes=(f"Delivery {local.run_id}",),
        )
    google = receipt.postmaster
    if google and (google.compliance is not None or google.daily is not None):
        yield Evidence(
            id="mail-domain",
            asset_id=asset.id,
            protocol="email",
            evidence_type="email.postmaster",
            observation_type=ObservationType.OBSERVED,
            source="Imported Postmaster v2 report",
            email=google,
        )


def _signature_record(sig: DKIMSignature, asset: Asset) -> Finding:
    """Preserve the verifier's result as a scoped informational record."""
    key = sig.public_key
    verdict = "verified" if sig.verified else "failed verification"
    # Preserve the historical verdict independently of current DKIM requirements.
    policy = (
        " RFC 8301 section 3.1 prohibits rsa-sha1 for DKIM signing and verification."
        if sig.signature_algorithm == "rsa-sha1"
        else ""
    )
    return Finding(
        id="dkim-signature",
        asset_id=asset.id,
        evidence_ids=("mail-delivery",),
        rule_id="email.dkim.signature",
        finding_type="email.dkim.signature",
        title=f"DKIM signature · {sig.domain} · {sig.selector} · {key.algorithm}-{key.bits}",
        description=(
            f"The imported verifier reported that this {sig.signature_algorithm} signature "
            f"{verdict}. Key owner {key.owner}. SPKI SHA-256 {key.spki_sha256}. "
            f"This observation covers one message.{policy}"
        ),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="email",
        algorithm=sig.signature_algorithm,
        primitive="signature",
        key_size=key.bits,
    )


def _session_record(local: MailDelivery, asset: Asset) -> Finding:
    """Attribute a recorded TLS negotiation to one delivery."""
    session = local.transport
    return Finding(
        id="smtp-session",
        asset_id=asset.id,
        evidence_ids=("mail-session",),
        rule_id="email.smtp.session",
        finding_type="email.smtp.session",
        title=f"SMTP delivery · {local.dkim.domain} · {session.tls}",
        description=(
            f"One saved SMTP session used {session.tls} with {session.cipher}. "
            f"Key exchange group {session.group or 'unreported'}. "
            "This receipt covers one connection."
        ),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="tls",
        protocol_version=session.tls,
        negotiated_group=session.group,
    )


def _inventory(receipt: EmailReceipt, asset: Asset) -> Iterator[Finding]:
    """Report positive inventory facts for finding consumers, without rating the domain."""
    if local := receipt.local:
        yield _signature_record(local.dkim, asset)
        yield _session_record(local, asset)
    google = receipt.postmaster
    if google and (google.compliance or google.daily):
        yield Finding(
            id="postmaster-report",
            asset_id=asset.id,
            evidence_ids=("mail-domain",),
            rule_id="email.postmaster",
            finding_type="email.postmaster",
            title=f"Postmaster report · {google.domain}",
            description=(
                f"Imported {len(google.compliance or {})} compliance states and "
                f"{len(google.daily or ())} daily rates. Domain aggregates only."
            ),
            severity=Severity.INFO,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.MEDIUM,
            protocol="email",
        )


def import_email(domain: str, path: Path) -> ScanResult:
    """Read a single bounded JSON receipt without DNS, SMTP or Google access."""
    started = datetime.now(UTC)
    host = domain.lower().removesuffix(".")
    target = EmailDomainTarget(host=host, original_input=domain, locator=f"email://{host}")
    receipt = _read_receipt(path, host)
    asset = Asset(
        id=asset_id(target),
        asset_type="email.domain",
        locator=target.locator,
        display_name=host,
        protocol="email",
    )
    findings = tuple(_inventory(receipt, asset))
    result = ScanResult(
        target=target,
        assets=(asset,),
        dependencies=(),
        findings=findings,
        evidence=tuple(_observations(receipt, asset)),
        coverage=tuple(_coverage(receipt)),
        scan=build_scan_metadata(
            scan_id=scan_id(target, scanner_name="email"),
            started_at=started,
            scanner_name="email",
            status="completed",
            total_attempts=0,
        ),
        summary=ScanSummary(
            target=target.locator,
            finding_count=len(findings),
            highest_severity=Severity.INFO if findings else None,
            readiness=Readiness.UNKNOWN,
            quscore_reason="Evidence import only. No domain grade.",
        ),
    )
    return _summarize(canonicalize_scan_result(result))


def _summarize(result: ScanResult) -> ScanResult:
    """Use the classified inventory for min/max, and only the SMTP session for KEX."""
    measured = [
        item
        for item in result.evidence
        if item.evidence_type != "tls.negotiation" or item.negotiated_group
    ]
    categories = scan_nist_quantum_security_levels(measured)
    summary = result.summary.model_copy(
        update={
            "nist_quantum_security_levels": categories,
            "nist_quantum_security_level_max": max(categories) if categories else None,
            "nist_levels": nist_levels(measured),
        }
    )
    return result.model_copy(update={"summary": summary})
