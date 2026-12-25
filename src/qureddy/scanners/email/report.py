# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved verifier receipt → domain-bound observations → canonical ScanResult.

Verification ran in the producer. Import never promotes one local session or
a domain statistic into a claim about all routes, messages or keys.
"""

from __future__ import annotations

import json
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
from qureddy.scanners.common.rollup import highest_severity, scan_nist_quantum_security_levels
from qureddy.scanners.email.dkim import signature_record
from qureddy.scanners.email.postmaster import PostmasterExport

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from qureddy.core.email import MailDelivery

_MAX_BYTES = 4 * 1024 * 1024


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous JSON before a second domain or measurement replaces the first."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field in email evidence")
    return result


def _parse_receipt(raw: bytes) -> EmailReceipt:
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except RecursionError as exc:
        raise ValueError("excessive receipt nesting") from exc
    if isinstance(data, dict) and "postmaster_v2" in data:
        if "postmaster" in data:
            raise ValueError("provide a single Postmaster source")
        data["postmaster"] = PostmasterExport.model_validate(data.pop("postmaster_v2")).normalize()
    return EmailReceipt.model_validate(data)


def _read_receipt(path: Path, domain: str) -> EmailReceipt:
    """Fail closed on mismatched domains, especially for delegated DKIM signers."""
    source = path.resolve(strict=True)
    if not source.is_file():
        raise TargetParseError("expected a regular receipt file")
    with source.open("rb") as stream:
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise TargetParseError("receipt exceeds 4 MiB")
    receipt = _parse_receipt(raw)
    if (receipt.postmaster and receipt.postmaster.domain.lower() != domain) or (
        receipt.local and (receipt.local.context().author_domain or "").lower() != domain
    ):
        raise TargetParseError("domain mismatch")
    google = receipt.postmaster
    if receipt.local is None and not (google and google.supplied):
        raise TargetParseError("no email evidence supplied")
    return receipt


def _coverage(receipt: EmailReceipt) -> Iterator[CoverageReceipt]:
    """Separate availability of verifier results, daily metrics and compliance."""
    status = CoverageState
    local = receipt.local
    if local is None:
        yield CoverageReceipt(
            collector="import", scope="Delivery", state=status.NOT_RUN, reason="No saved delivery"
        )
    else:
        signatures = local.signatures
        incomplete = any(sig.verified is None for sig in signatures)
        yield CoverageReceipt(
            collector="import",
            scope="Saved delivery",
            state=status.PARTIAL if incomplete else status.COMPLETE,
            reason=f"{len(signatures)} saved signatures" if signatures else "Unsigned message",
        )
        if local.transport is None:
            yield CoverageReceipt(
                collector="import",
                scope="SMTP session",
                state=status.NOT_RUN,
                reason="No SMTP session supplied",
            )
    google = receipt.postmaster
    for scope, rows in (
        ("Compliance", google.compliance if google else None),
        ("Daily rates", google.daily if google else None),
    ):
        daily = scope == "Daily rates"
        error = (google.daily_error if daily else google.compliance_error) if google else None
        if error:
            state, reason = (status.PARTIAL if rows else status.FAILED), f"Provider HTTP {error}"
        elif google and not daily and google.parent_only:
            state, reason = status.PARTIAL, "Parent domain only. No matching child data"
        elif rows is None:
            state, reason = status.NOT_RUN, "No response supplied"
        elif daily and google and google.partial:
            state, reason = status.PARTIAL, "Additional pages available"
        elif daily and google and google.missing:
            state, reason = status.PARTIAL, f"{google.missing} requested measurements unavailable"
        elif not rows:
            state, reason = status.PARTIAL, "No measurements returned"
        else:
            state, reason = status.COMPLETE, "Supplied rows only"
        yield CoverageReceipt(collector="Postmaster v2", scope=scope, state=state, reason=reason)


def _observations(receipt: EmailReceipt, asset: Asset) -> Iterator[Evidence]:
    """Keep delivery and receiver aggregates separately attributable."""
    if local := receipt.local:
        yield from _delivery_observations(local, asset)
    google = receipt.postmaster
    if google and google.supplied:
        yield Evidence(
            id="mail-domain",
            asset_id=asset.id,
            protocol="email",
            evidence_type="email.postmaster",
            observation_type=ObservationType.OBSERVED,
            source="Imported Postmaster v2 report",
            email=google,
        )


def _delivery_observations(local: MailDelivery, asset: Asset) -> Iterator[Evidence]:
    """One signature per observation, plus one copy of the shared delivery context."""
    for sig in local.signatures:
        yield Evidence(
            id=sig.signature_sha256,
            asset_id=asset.id,
            protocol="email",
            evidence_type="email.dkim.signature",
            observation_type=ObservationType.OBSERVED,
            source="Imported DKIM verifier receipt",
            email=sig,
            algorithm=sig.signature_algorithm,
            primitive="signature",
            key_bits=sig.public_key.bits if sig.public_key else None,
        )
    session = local.transport
    yield Evidence(
        id="mail-delivery",
        asset_id=asset.id,
        protocol="tls" if session else "email",
        evidence_type="tls.negotiation" if session else "email.delivery",
        observation_type=ObservationType.NEGOTIATED if session else ObservationType.OBSERVED,
        source="Imported SMTP session" if session else "Imported message context",
        email=local.context(),
        protocol_version=session.tls if session else None,
        cipher_suite=session.cipher if session else None,
        negotiated_group=session.group if session else None,
        notes=(f"Delivery {local.run_id}",),
    )


def _session_record(local: MailDelivery, asset: Asset) -> Finding:
    """Attribute transport only when this message has a saved session."""
    session = local.transport
    detail = (
        f"One saved SMTP session used {session.tls} with {session.cipher}. "
        f"Key exchange group {session.group or 'unreported'}. This receipt covers one connection."
        if session
        else "No SMTP session supplied. Transport security is unknown."
    )
    rule = "email.smtp.session" if session else "email.delivery"
    return Finding(
        id="mail-context",
        asset_id=asset.id,
        evidence_ids=("mail-delivery",),
        rule_id=rule,
        finding_type=rule,
        title=f"SMTP delivery · {asset.display_name} · {session.tls}"
        if session
        else f"Mail delivery · {asset.display_name}",
        description=detail if local.signatures else f"Unsigned message. {detail}",
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="tls" if session else "email",
        protocol_version=session.tls if session else None,
        negotiated_group=session.group if session else None,
    )


def _inventory(receipt: EmailReceipt, asset: Asset) -> Iterator[Finding]:
    """Report positive inventory facts for finding consumers, without rating the domain."""
    if local := receipt.local:
        for sig in local.signatures:
            yield signature_record(sig, asset, sig.signature_sha256)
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
            highest_severity=highest_severity(list(findings)),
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
