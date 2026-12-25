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
    EmailDomainTarget,
    Evidence,
    Finding,
    ObservationType,
    Readiness,
    ScanResult,
    ScanSummary,
    Severity,
)
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.rollup import (
    highest_severity,
    scan_nist_quantum_security_levels,
    scan_quscore,
    scan_readiness,
)
from qureddy.scanners.email.coverage import email_coverage, postmaster_description
from qureddy.scanners.email.dkim import signature_record
from qureddy.scanners.email.inputs import read_email
from qureddy.scanners.email.live import scan_domain_live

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
    if local.dkim is None:
        facts.append("No signature examination supplied.")
    elif not local.signatures:
        facts.append("Unsigned message.")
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
    # Track DKIM examination state to distinguish dkim=[] from dkim=null (#1642).
    dkim_suffix = ".unsigned" if local.dkim is not None else ".unexamined"
    if session:
        rule = "email.smtp.session"
        # The finding type distinguishes outcomes with no TLS parameters.
        finding_type = f"{rule}.{session.outcome}{dkim_suffix}"
        title = f"SMTP session · {asset.display_name} · {session.outcome_label}"
        detail = f"One saved SMTP session. {session.outcome_label}."
        if evidence.evidence_type == "tls.negotiation":
            detail += f" Key exchange group {evidence.negotiated_group or 'unreported'}."
    else:
        rule = "email.delivery"
        finding_type = f"{rule}{dkim_suffix}"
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


def _policy_findings(
    asset: Asset, local: MailDelivery, *, live: bool = False
) -> Iterator[Finding]:
    """Generate findings for DMARC, SPF, MTA-STS, TLS-RPT, and MX from policy data."""
    source = "Live DNS lookup" if live else "Imported policy"
    policy = local.policy
    contacts = local.contacts
    route = local.route

    # DMARC finding
    if policy and policy.dmarc:
        dmarc_level = policy.dmarc  # none, quarantine, reject
        severity = {
            "reject": Severity.INFO,
            "quarantine": Severity.LOW,
            "none": Severity.MEDIUM,
        }.get(dmarc_level, Severity.MEDIUM)
        alignment_parts = []
        if policy.adkim:
            alignment_parts.append(f"DKIM alignment {'strict' if policy.adkim == 's' else 'relaxed'}")
        if policy.aspf:
            alignment_parts.append(f"SPF alignment {'strict' if policy.aspf == 's' else 'relaxed'}")
        alignment = ". ".join(alignment_parts) + "." if alignment_parts else ""
        yield Finding(
            id="dmarc-policy",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.dmarc.policy",
            finding_type=f"email.dmarc.policy.{dmarc_level}",
            title=f"DMARC policy · {asset.display_name} · {dmarc_level}",
            description=f"{source}. DMARC policy is '{dmarc_level}'. {alignment}",
            severity=severity,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc7489.html",),
        )
    elif policy is not None and policy.dmarc is None:
        yield Finding(
            id="dmarc-policy",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.dmarc.policy",
            finding_type="email.dmarc.policy.missing",
            title=f"DMARC policy · {asset.display_name} · missing",
            description=f"{source}. No DMARC policy found.",
            severity=Severity.HIGH,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc7489.html",),
        )

    # SPF finding
    if policy and policy.spf:
        spf_record = policy.spf
        # Analyze SPF strictness
        if spf_record.endswith("-all"):
            strictness, severity = "hard fail", Severity.INFO
        elif spf_record.endswith("~all"):
            strictness, severity = "soft fail", Severity.LOW
        elif spf_record.endswith("?all"):
            strictness, severity = "neutral", Severity.MEDIUM
        else:
            strictness, severity = "unknown", Severity.LOW
        yield Finding(
            id="spf-record",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.spf.record",
            finding_type=f"email.spf.record.{strictness.replace(' ', '_')}",
            title=f"SPF record · {asset.display_name} · {strictness}",
            description=f"{source}. SPF record present with {strictness} policy.",
            severity=severity,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc7208.html",),
        )
    elif policy is not None and policy.spf is None:
        yield Finding(
            id="spf-record",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.spf.record",
            finding_type="email.spf.record.missing",
            title=f"SPF record · {asset.display_name} · missing",
            description=f"{source}. No SPF record found.",
            severity=Severity.MEDIUM,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc7208.html",),
        )

    # MX finding
    if route and route.mx:
        yield Finding(
            id="mx-record",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.mx.record",
            finding_type="email.mx.record.present",
            title=f"MX record · {asset.display_name} · {route.mx}",
            description=f"{source}. Primary MX is {route.mx}.",
            severity=Severity.INFO,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
        )

    # MTA-STS finding
    if route and route.sts_id:
        yield Finding(
            id="mta-sts-policy",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.mta_sts.policy",
            finding_type="email.mta_sts.policy.present",
            title=f"MTA-STS · {asset.display_name} · enabled",
            description=f"{source}. MTA-STS policy ID: {route.sts_id}.",
            severity=Severity.INFO,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc8461.html",),
        )
    elif route is not None and route.sts_id is None:
        yield Finding(
            id="mta-sts-policy",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.mta_sts.policy",
            finding_type="email.mta_sts.policy.missing",
            title=f"MTA-STS · {asset.display_name} · not configured",
            description=f"{source}. No MTA-STS policy found.",
            severity=Severity.LOW,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc8461.html",),
        )

    # TLS-RPT finding
    if contacts and contacts.tls_reports:
        endpoints = ", ".join(contacts.tls_reports)
        yield Finding(
            id="tls-rpt-record",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.tls_rpt.record",
            finding_type="email.tls_rpt.record.present",
            title=f"TLS-RPT · {asset.display_name} · enabled",
            description=f"{source}. TLS-RPT reports to: {endpoints}.",
            severity=Severity.INFO,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc8460.html",),
        )
    elif contacts is not None and not contacts.tls_reports:
        yield Finding(
            id="tls-rpt-record",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.tls_rpt.record",
            finding_type="email.tls_rpt.record.missing",
            title=f"TLS-RPT · {asset.display_name} · not configured",
            description=f"{source}. No TLS-RPT record found.",
            severity=Severity.LOW,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc8460.html",),
        )

    # DMARC report endpoints
    if contacts and contacts.dmarc_reports:
        endpoints = ", ".join(contacts.dmarc_reports)
        yield Finding(
            id="dmarc-reports",
            asset_id=asset.id,
            evidence_ids=("mail-delivery",),
            rule_id="email.dmarc.reports",
            finding_type="email.dmarc.reports.present",
            title=f"DMARC reports · {asset.display_name} · configured",
            description=f"{source}. DMARC reports to: {endpoints}.",
            severity=Severity.INFO,
            readiness=Readiness.UNKNOWN,
            confidence=Confidence.HIGH if live else Confidence.MEDIUM,
            protocol="email",
            references=("https://www.rfc-editor.org/rfc/rfc7489.html#section-7",),
        )


def _inventory(
    asset: Asset,
    local: MailDelivery | None,
    evidence: tuple[Evidence, ...],
    coverage: tuple[CoverageReceipt, ...],
    *,
    live: bool = False,
) -> Iterator[Finding]:
    """Project each finding from its observation. Coverage-only responses stay visible."""
    for item in evidence:
        data = item.email
        if isinstance(data, DKIMSignature):
            yield signature_record(data, asset, item.id, item.source)
        elif isinstance(data, DeliveryContext) and local is not None:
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
    # Generate policy findings for live DNS scans or when policy data is present
    if local is not None and (live or local.policy or local.contacts or local.route):
        yield from _policy_findings(asset, local, live=live)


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


def scan_email_live(domain: str) -> ScanResult:
    """Scan a domain via live DNS lookups for DMARC, SPF, MTA-STS, TLS-RPT, and MX records."""
    started = datetime.now(UTC)
    receipt = scan_domain_live(domain)

    # Build target from domain
    host = domain.lower().removesuffix(".")
    target = EmailDomainTarget(host=host, original_input=domain, locator=f"email://{host}")

    asset = Asset(
        id=asset_id(target),
        asset_type="email.domain",
        locator=target.locator,
        display_name=target.host,
        protocol="email",
    )

    # No DKIM key provided for live scans
    evidence = tuple(_observations(receipt, asset, checked=False))
    coverage = tuple(email_coverage(receipt))
    findings = tuple(_inventory(asset, receipt.local, evidence, coverage, live=True))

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
            total_attempts=len(evidence),
        ),
        summary=ScanSummary(
            target=target.locator,
            finding_count=len(findings),
            highest_severity=highest_severity(list(findings)),
            readiness=Readiness.UNKNOWN,
            quscore_reason="Live DNS scan. Policy grade only.",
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
    quscore, quscore_reason = scan_quscore("email", list(result.evidence), list(result.findings))
    readiness = scan_readiness(list(result.findings), list(result.evidence))
    summary = result.summary.model_copy(
        update={
            "nist_quantum_security_levels": categories,
            "nist_quantum_security_level_max": max(categories) if categories else None,
            "quscore": quscore,
            "quscore_reason": quscore_reason,
            "readiness": readiness,
        }
    )
    return result.model_copy(update={"summary": summary})
