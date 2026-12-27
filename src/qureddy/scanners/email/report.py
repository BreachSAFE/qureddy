# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved message or receipt → domain-bound observations → canonical ScanResult.

A verifier statement can come from a receipt or a check against a supplied key.
One session or statistic cannot establish a claim about all routes or messages.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import uuid4

from qureddy.core.email import (
    DNS_DKIM_SOURCE,
    OFFLINE_DKIM_SOURCE,
    DKIMSignature,
    EmailReceipt,
    PostmasterReport,
)
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_scope import (
    INBOX_MESSAGE_SOURCE,
    LIVE_SMTP_SOURCE,
    signature_source,
    smtp_endpoint_id,
)
from qureddy.core.ids import asset_id, canonicalize_scan_result
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    FailureCategory,
    Finding,
    ObservationType,
    Readiness,
    ScanResult,
    ScanSummary,
    Severity,
)
from qureddy.core.signature_exposure import with_signature_risk
from qureddy.scanners.common.assets import build_domain_asset, build_endpoint_asset
from qureddy.scanners.common.dns_evidence import dns_attempts
from qureddy.scanners.common.dns_findings import dns_findings
from qureddy.scanners.common.metadata import build_inventory_metadata
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.email.bimi import LogoCheck, collect_logo
from qureddy.scanners.email.coverage import (
    add_publication_coverage,
    email_coverage,
    postmaster_description,
)
from qureddy.scanners.email.dkim import signature_record
from qureddy.scanners.email.domain_policy import has_policy_answer
from qureddy.scanners.email.domain_report import domain_evidence, domain_findings
from qureddy.scanners.email.inputs import read_email
from qureddy.scanners.email.message_report import message_findings
from qureddy.scanners.email.posture import assess_email_posture
from qureddy.scanners.email.posture_facts import postmaster_rate_facts
from qureddy.scanners.email.publisher import published_policy
from qureddy.scanners.email.session import (
    session_evidence,
    session_record,
    smtp_certificate,
    submission_failure_finding,
)
from qureddy.scanners.email.sts_https import collect_sts, sts_coverage
from qureddy.scanners.email.submission import SMTP_TIMEOUT_SECONDS, connect_smtp

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping
    from pathlib import Path
    from typing import BinaryIO

    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.email import MailDelivery
    from qureddy.core.email_sts import STSObservation
    from qureddy.core.models import EmailDomainTarget, ReportTarget, RuntimeDependency, ScanTarget
    from qureddy.scanners.email.profile import EmailProfile


def _domain_observations(
    receipt: EmailReceipt, asset: Asset, logo: LogoCheck | None, sts: STSObservation | None
) -> Iterator[Evidence]:
    """Keep provider and DNS data on the domain, regardless of delivery count."""
    yield from domain_evidence(receipt, asset, logo, sts)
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
            source=signature_source(sig, source),
            email=sig,
            algorithm=sig.signature_algorithm,
            primitive="signature",
            key_bits=sig.public_key.bits if sig.public_key else None,
        )
    origin = INBOX_MESSAGE_SOURCE if source == DNS_DKIM_SOURCE else None
    yield session_evidence(local.context(), asset, source=origin)


def _examination_record(asset: Asset, evidence: Evidence, data: DeliveryContext) -> Finding:
    """Distinguish an examined message with no signature from a missing examination."""
    rule = f"email.dkim.{data.dkim_examination}"
    unsigned = data.dkim_examination == "unsigned"
    outcome = "Unsigned message" if unsigned else "No DKIM examination supplied"
    return Finding(
        id="mail-examination",
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=rule,
        finding_type=rule,
        title=f"{outcome} · {asset.display_name}",
        description=f"{outcome}. No DKIM verification result is available for this message.",
        severity=Severity.MEDIUM if unsigned else Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="email",
    )


def _inventory(
    asset: Asset,
    evidence: tuple[Evidence, ...],
    coverage: tuple[CoverageReceipt, ...],
    key_ids: Mapping[str, str],
) -> Iterator[Finding]:
    """Project each finding from its observation. Coverage-only responses stay visible."""
    for item in evidence:
        data = item.email
        if isinstance(data, DKIMSignature):
            yield signature_record(data, asset, item.id, item.source, key_ids.get(data.key_owner))
        elif isinstance(data, DeliveryContext):
            if not data.unbound_message:
                if data.message_sha256 and data.dkim_examination != "signed":
                    yield _examination_record(asset, item, data)
                yield session_record(data, asset, item)
            yield from message_findings(data, item, key_ids)
        elif isinstance(data, PostmasterReport) and any(
            (data.compliance, data.verdicts, data.daily)
        ):
            # Finding-only exports lack the evidence table. Keep the measured
            # values beside their coverage without changing compliance identity.
            description = postmaster_description(data, coverage)
            yield Finding(
                id="postmaster-report",
                asset_id=asset.id,
                evidence_ids=(item.id,),
                rule_id="email.postmaster",
                finding_type="email.postmaster",
                postmaster=data.assessment,
                title=f"Postmaster report · {data.domain}",
                description=" ".join((description, *postmaster_rate_facts(data))),
                severity=Severity.INFO,
                readiness=Readiness.UNKNOWN,
                confidence=Confidence.MEDIUM,
                protocol="email",
            )


def _asset(target: EmailDomainTarget, delivery: str | None = None) -> Asset:
    """The root remains stable across imports. Child identities bind repeated deliveries."""
    if not delivery and not target.is_message:
        return build_domain_asset(target)
    locator = f"{target.locator}/deliveries/{delivery}" if delivery else target.locator
    return Asset(
        id=asset_id(target, scope=locator if delivery else None),
        asset_type="email.delivery" if delivery else "email.message",
        locator=locator,
        display_name=target.host,
        protocol="email",
    )


def _collect(
    target: EmailDomainTarget,
    receipt: EmailReceipt,
    coverage: tuple[CoverageReceipt, ...],
    *,
    source: str,
    logo: LogoCheck | None,
    sts: STSObservation | None,
) -> tuple[tuple[Asset, ...], tuple[Evidence, ...], tuple[Finding, ...]]:
    """Group before canonicalization to avoid crossing message or receiver boundaries."""
    root = _asset(target)
    assets = [root]
    evidence: list[Evidence] = []
    findings: list[Finding] = []
    shared = tuple(_domain_observations(receipt, root, logo, sts))
    # Saved reports can contain unrelated TXT records. Only the live inbox used these lookups.
    key_ids = {
        row.dns.name: row.id
        for row in shared
        if source == DNS_DKIM_SOURCE and row.dns and row.dns.rrtype == "TXT"
    }
    messages = receipt.messages
    for message in messages:
        child = _asset(target, message.run_id) if len(messages) > 1 else root
        if child is not root:
            assets.append(child)
        items = tuple(_delivery_observations(message, child, source))
        if child is not root:
            items = tuple(
                row.model_copy(update={"id": f"{message.run_id}-{row.id}"}) for row in items
            )
        evidence.extend(items)
        findings.extend(_inventory(child, items, (), key_ids))
    evidence.extend(shared)
    findings.extend(_inventory(root, shared, coverage, {}))
    findings.extend(domain_findings(receipt, root, shared, logo, sts))
    return tuple(assets), tuple(evidence), tuple(findings)


def import_email(
    domain: str | None,
    path: Path | BinaryIO,
    *,
    key_file: Path | None = None,
    profile: EmailProfile | None = None,
) -> ScanResult:
    """Import domain observations or a bounded message batch into one canonical result."""
    started = datetime.now(UTC)
    target, receipt = read_email(domain, path, key_file, profile)
    checked = key_file is not None or bool(profile and profile.used_keys)
    source = OFFLINE_DKIM_SOURCE if checked else "Imported DKIM verifier receipt"
    return _build_report(target, receipt, started, source=source)


def check_publisher(domain: str) -> ScanResult:
    """Only the CLI's explicit domain route selects the system resolver."""
    started = datetime.now(UTC)
    target, receipt = published_policy(domain)
    return _build_report(target, receipt, started, resolved=True)


def check_inbox(
    domain: str, endpoint: str, *, user: str, password: Callable[[], str]
) -> ScanResult:
    """One original message and its author policy share the same report and scoring path."""
    from qureddy.scanners.email.inbox import read_inbox  # noqa: PLC0415

    started = datetime.now(UTC)
    target, receipt = read_inbox(domain, endpoint, user=user, password=password)
    return _build_report(target, receipt, started, source=DNS_DKIM_SOURCE, resolved=True)


def _build_report(
    target: EmailDomainTarget,
    receipt: EmailReceipt,
    started: datetime,
    *,
    source: str = "Imported DKIM verifier receipt",
    resolved: bool = False,
) -> ScanResult:
    """Preserve one canonical assembly path for local imports and resolver answers."""
    coverage = tuple(email_coverage(receipt, resolved=resolved))
    failed = resolved and not receipt.messages and not has_policy_answer(target.host, receipt.dns)
    failure = FailureCategory.TARGET_SCAN_FAILED if failed else None
    logo = collect_logo(target.host, receipt.dns) if resolved else None
    sts = collect_sts(target.host, receipt.dns) if resolved else None
    assets, evidence, findings = _collect(
        target, receipt, coverage, source=source, logo=logo, sts=sts
    )
    if receipt.dns:
        coverage = add_publication_coverage(coverage, findings, sts_coverage(sts, findings))
        findings += tuple(dns_findings(evidence, resolved=resolved))
    attempts = dns_attempts(receipt.dns) + int(logo is not None) + int(sts is not None)
    return _finish(
        target,
        started,
        (assets, evidence, findings),
        coverage,
        failure,
        attempts=attempts if resolved else 0,
    )


def check_submission(target: ScanTarget) -> ScanResult:
    """Record a single verified SMTP connection independently of deliveries or policy."""
    started = datetime.now(UTC)
    asset = build_endpoint_asset(target, asset_type="email.smtp", protocol="email")
    connection, coverage = connect_smtp(target)
    if connection is None:
        return _failed_submission(target, asset, started, coverage)
    session, der = connection
    context = DeliveryContext(run_id=uuid4().hex, transport=session, dkim_examination="unexamined")
    negotiation = session_evidence(context, asset, source=LIVE_SMTP_SOURCE)
    leaves, findings, inventory, dependency = smtp_certificate(
        asset, der, now=started, timeout_seconds=SMTP_TIMEOUT_SECONDS
    )
    session_finding = session_record(context, asset, negotiation)
    return _finish(
        target,
        started,
        ((asset,), (negotiation, *leaves), (session_finding, *findings)),
        (coverage, inventory),
        None,
        attempts=1,
        dependencies=(dependency,) if dependency else (),
    )


def _failed_submission(
    target: ScanTarget, asset: Asset, started: datetime, coverage: CoverageReceipt
) -> ScanResult:
    """Retain only what the failed attempt established about this endpoint."""
    observation = Evidence(
        id="mail-connection",
        asset_id=asset.id,
        protocol="email",
        source=LIVE_SMTP_SOURCE,
        evidence_type="email.smtp.connection",
        observation_type=ObservationType.NOT_TESTABLE,
        failure_category=coverage.failure_category,
        notes=(coverage.reason,) if coverage.reason else (),
    )
    finding = submission_failure_finding(observation)
    return _finish(
        target,
        started,
        ((asset,), (observation,), (finding,) if finding else ()),
        (coverage,),
        coverage.failure_category,
        attempts=1,
    )


def _finish(
    target: ReportTarget,
    started: datetime,
    inventory: tuple[tuple[Asset, ...], tuple[Evidence, ...], tuple[Finding, ...]],
    coverage: tuple[CoverageReceipt, ...],
    failure: FailureCategory | None,
    *,
    attempts: int,
    dependencies: tuple[RuntimeDependency, ...] = (),
) -> ScanResult:
    """Canonicalize source links before computing any email score or export."""
    assets, evidence, findings = inventory
    result = ScanResult(
        target=target,
        assets=assets,
        dependencies=dependencies,
        findings=findings,
        evidence=evidence,
        coverage=coverage,
        scan=build_inventory_metadata(target, started, failure, attempts=attempts),
        summary=ScanSummary(
            target=target.locator,
            failure_category=failure,
            finding_count=len(findings),
            readiness=Readiness.UNKNOWN,
        ),
    )
    return _summarize(canonicalize_scan_result(result))


def _summarize(result: ScanResult) -> ScanResult:
    """A single observed session contributes only the negotiated parameters."""
    summary = build_scan_summary(
        result.target,
        list(result.findings),
        list(result.evidence),
        result.summary.failure_category,
        protocol="email",
        interpretation=assess_email_posture(result),
        smtp_asset_id=smtp_endpoint_id(result) if result.summary.failure_category is None else None,
    )
    # Rebuilding the assessment after canonicalization must preserve endpoint identity.
    fields = result.target.transport_fields()
    if fields and summary.failure_category:
        for receipt in result.coverage:
            if receipt.collector == "SMTP" and receipt.failure_category and receipt.reason:
                fields["quscore_reason"] = f"{receipt.reason} No transport grade."
                break
    summary = with_signature_risk(summary, result.summary.signature_exposure)
    return result.model_copy(update={"summary": summary.model_copy(update=fields)})
