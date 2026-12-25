# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved message or receipt → domain-bound observations → canonical ScanResult.

A verifier statement can come from a receipt or a check against a supplied key.
One session or statistic cannot establish a claim about all routes or messages.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.email import OFFLINE_DKIM_SOURCE, DKIMSignature, EmailReceipt, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.ids import asset_id, canonicalize_scan_result, scan_id
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    Finding,
    ObservationType,
    Readiness,
    ScanResult,
    ScanSummary,
    Severity,
)
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.rollup import highest_severity, scan_nist_quantum_security_levels
from qureddy.scanners.email.coverage import email_coverage, postmaster_description
from qureddy.scanners.email.dkim import signature_record
from qureddy.scanners.email.inputs import read_email
from qureddy.scanners.email.posture import assess_email_posture

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path
    from typing import BinaryIO

    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.email import MailDelivery
    from qureddy.core.email_policy import MailPolicy, MailRoute


def _observations(receipt: EmailReceipt, asset: Asset, *, checked: bool) -> Iterator[Evidence]:
    """Keep delivery and receiver aggregates separately attributable."""
    if local := receipt.local:
        source = OFFLINE_DKIM_SOURCE if checked else "Imported DKIM verifier receipt"
        yield from _delivery_observations(local, asset, source)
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


def _delivery_observations(local: MailDelivery, asset: Asset, source: str) -> Iterator[Evidence]:
    """One signature per observation, plus one copy of the shared delivery context."""
    for sig in local.signatures:
        yield Evidence(
            id=sig.signature_sha256,
            asset_id=asset.id,
            protocol="email",
            evidence_type="email.dkim.signature",
            observation_type=ObservationType.OBSERVED,
            source="DKIM signature header" if sig.verdict == "unchecked" else source,
            email=sig,
            algorithm=sig.signature_algorithm,
            primitive="signature",
            key_bits=sig.public_key.bits if sig.public_key else None,
        )
    yield _session_evidence(local, asset)


def _session_evidence(local: MailDelivery, asset: Asset) -> Evidence:
    session = local.transport
    # Keep incomplete parameters on the receipt. Promoting even a lone group
    # to shared crypto evidence would classify it as a negotiated exchange.
    if session and session.has_negotiation:
        protocol, kind, observation = "tls", "tls.negotiation", ObservationType.NEGOTIATED
        version, cipher, group = session.tls, session.cipher, session.group
    else:
        protocol, kind, observation = "email", "email.delivery", ObservationType.OBSERVED
        version = cipher = group = None
    return Evidence(
        id="mail-delivery",
        asset_id=asset.id,
        protocol=protocol,
        evidence_type=kind,
        observation_type=observation,
        source="Imported SMTP session" if session else "Imported message context",
        email=local.context(),
        protocol_version=version,
        cipher_suite=cipher,
        negotiated_group=group,
        notes=(f"Delivery {local.run_id}",),
    )


def _delivery_description(local: MailDelivery, detail: str) -> str:
    """Include explicit receiver claims in flat projections without inferring any pass."""
    facts = [detail]
    if (policy := local.policy) and policy.authserv_id:
        facts.append(_receiver_description(policy))
    if route := local.route:
        facts.append(_route_description(route))
    return " ".join(facts)


def _receiver_description(policy: MailPolicy) -> str:
    return (
        f"Receiver {policy.authserv_id} reported SPF {policy.receiver_spf or 'unknown'}, "
        f"DMARC {policy.receiver_dmarc or 'unknown'} and "
        f"disposition {policy.receiver_disposition or 'unknown'}."
    )


def _route_description(route: MailRoute) -> str:
    return (
        f"Recorded MX {route.mx} for {route.recipient_domain}. "
        f"MTA-STS retrieval {route.sts_fetch or 'unknown'}, "
        f"DNSSEC {route.dnssec or 'unknown'}, TLSA {route.tlsa or 'unknown'}."
    )


def _session_record(local: MailDelivery, asset: Asset, evidence: Evidence) -> Finding:
    """Attribute transport only when this message has a saved session."""
    session = local.transport
    if session:
        rule = "email.smtp.session"
        # The finding type distinguishes outcomes with no TLS parameters.
        finding_type = f"{rule}.{session.outcome}"
        title = f"SMTP session · {asset.display_name} · {session.outcome_label}"
        detail = f"One saved SMTP session. {session.outcome_label}."
        if evidence.evidence_type == "tls.negotiation":
            detail += f" Key exchange group {evidence.negotiated_group or 'unreported'}."
    else:
        rule = finding_type = "email.delivery"
        title = f"Mail delivery · {asset.display_name}"
        detail = "No SMTP session supplied. Transport security is unknown."
    return Finding(
        id="mail-context",
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=rule,
        finding_type=finding_type,
        title=title,
        description=_delivery_description(local, detail),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol=evidence.protocol,
        protocol_version=evidence.protocol_version,
        negotiated_group=evidence.negotiated_group,
    )


def _examination_record(asset: Asset, evidence: Evidence, data: DeliveryContext) -> Finding:
    """Distinguish an examined message with no signature from a missing examination."""
    rule = f"email.dkim.{data.dkim_examination}"
    outcome = (
        "Unsigned message"
        if data.dkim_examination == "unsigned"
        else "No DKIM examination supplied"
    )
    return Finding(
        id="mail-examination",
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=rule,
        finding_type=rule,
        title=f"{outcome} · {asset.display_name}",
        description=f"{outcome}. No DKIM verification result is available for this message.",
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="email",
    )


def _inventory(
    asset: Asset,
    local: MailDelivery | None,
    evidence: tuple[Evidence, ...],
    coverage: tuple[CoverageReceipt, ...],
) -> Iterator[Finding]:
    """Project each finding from its observation. Coverage-only responses stay visible."""
    for item in evidence:
        data = item.email
        if isinstance(data, DKIMSignature):
            yield signature_record(data, asset, item.id, item.source)
        elif isinstance(data, DeliveryContext) and local is not None:
            if data.message_sha256 and data.dkim_examination != "signed":
                yield _examination_record(asset, item, data)
            yield _session_record(local, asset, item)
        elif isinstance(data, PostmasterReport) and any(
            (data.compliance, data.verdicts, data.daily)
        ):
            yield Finding(
                id="postmaster-report",
                asset_id=asset.id,
                evidence_ids=(item.id,),
                rule_id="email.postmaster",
                finding_type="email.postmaster",
                postmaster=data.assessment,
                title=f"Postmaster report · {data.domain}",
                description=postmaster_description(data, coverage),
                severity=Severity.INFO,
                readiness=Readiness.UNKNOWN,
                confidence=Confidence.MEDIUM,
                protocol="email",
            )


def import_email(
    domain: str | None, path: Path | BinaryIO, *, key_file: Path | None = None
) -> ScanResult:
    """Import one bounded message or saved report through the same evidence pipeline."""
    started = datetime.now(UTC)
    target, receipt = read_email(domain, path, key_file)
    asset = Asset(
        id=asset_id(target),
        asset_type="email.domain",
        locator=target.locator,
        display_name=target.host,
        protocol="email",
    )
    evidence = tuple(_observations(receipt, asset, checked=key_file is not None))
    coverage = tuple(email_coverage(receipt))
    findings = tuple(_inventory(asset, receipt.local, evidence, coverage))
    result = ScanResult(
        target=target,
        assets=(asset,),
        dependencies=(),
        findings=findings,
        evidence=evidence,
        coverage=coverage,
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
    """A saved session contributes inventory, never a range of offered exchanges."""
    measured = [
        item
        for item in result.evidence
        if item.evidence_type != "tls.negotiation" or item.negotiated_group
    ]
    categories = scan_nist_quantum_security_levels(measured)
    interpretation = assess_email_posture(result)
    summary = result.summary.model_copy(
        update={
            "interpretation": interpretation,
            "readiness": interpretation.effective,
            "nist_quantum_security_levels": categories,
            "nist_quantum_security_level_max": max(categories) if categories else None,
        }
    )
    return result.model_copy(update={"summary": summary})
