# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved message or receipt → domain-bound observations → canonical ScanResult.

A verifier statement can come from a receipt or a check against a supplied key.
One session or statistic cannot establish a claim about all routes or messages.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.email import (
    DNS_DKIM_SOURCE,
    OFFLINE_DKIM_SOURCE,
    DKIMSignature,
    EmailReceipt,
    PostmasterReport,
)
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.email_score import delivery_scores
from qureddy.core.ids import asset_id, canonicalize_scan_result, scan_id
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
from qureddy.scanners.common.assets import build_domain_asset
from qureddy.scanners.common.metadata import build_scan_metadata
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
from qureddy.scanners.email.posture_facts import receiver_authentication_facts
from qureddy.scanners.email.publisher import published_policy
from qureddy.scanners.email.sts_https import collect_sts, sts_coverage

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping
    from pathlib import Path
    from typing import BinaryIO

    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.email import MailDelivery
    from qureddy.core.email_policy import MailPolicy, MailRoute
    from qureddy.core.email_sts import STSObservation
    from qureddy.core.models import EmailDomainTarget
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
            source="DKIM signature header" if sig.verdict == "unchecked" else source,
            email=sig,
            algorithm=sig.signature_algorithm,
            primitive="signature",
            key_bits=sig.public_key.bits if sig.public_key else None,
        )
    context = _session_evidence(local, asset)
    if source == DNS_DKIM_SOURCE:
        context = context.model_copy(update={"source": "Collected inbox message"})
    yield context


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
        source=local.source or ("Imported SMTP session" if session else "Imported message context"),
        email=local.context(),
        protocol_version=version,
        cipher_suite=cipher,
        negotiated_group=group,
        notes=(f"Delivery {local.run_id}",),
    )


def _delivery_description(local: DeliveryContext, detail: str) -> str:
    """Include explicit receiver claims in flat projections without inferring any pass."""
    facts = [detail]
    if (policy := local.policy) and policy.authserv_id:
        facts.append(_receiver_description(policy))
    if route := local.route:
        facts.append(_route_description(route))
    return " ".join(facts)


def _receiver_description(policy: MailPolicy) -> str:
    detail = (
        f"Receiver {policy.authserv_id} reported SPF {policy.receiver_spf or 'unknown'}, "
        f"DMARC {policy.receiver_dmarc or 'unknown'} and "
        f"disposition {policy.receiver_disposition or 'unknown'}."
    )

    return " ".join((detail, *receiver_authentication_facts(policy)))


def _route_description(route: MailRoute) -> str:
    return (
        f"Recorded MX {route.mx} for {route.recipient_domain}. "
        f"MTA-STS retrieval {route.sts_fetch or 'unknown'}, "
        f"DNSSEC {route.dnssec or 'unknown'}, TLSA {route.tlsa or 'unknown'}."
    )


def _session_record(local: DeliveryContext, asset: Asset, evidence: Evidence) -> Finding:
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
                yield _session_record(data, asset, item)
            yield from message_findings(data, item, key_ids)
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
    attempts = len(receipt.dns) + int(logo is not None) + int(sts is not None)
    result = ScanResult(
        target=target,
        assets=assets,
        dependencies=(),
        findings=findings,
        evidence=evidence,
        coverage=coverage,
        scan=build_scan_metadata(
            scan_id=scan_id(target, scanner_name="email"),
            started_at=started,
            scanner_name="email",
            status=failure.value if failure else "completed",
            total_attempts=attempts if resolved else 0,
        ),
        summary=ScanSummary(
            target=target.locator,
            failure_category=failure,
            finding_count=len(findings),
            readiness=Readiness.UNKNOWN,
        ),
    )
    return _summarize(canonicalize_scan_result(result))


def _summarize(result: ScanResult) -> ScanResult:
    """A saved session contributes inventory, never a range of offered exchanges."""
    summary = build_scan_summary(
        result.target,
        list(result.findings),
        list(result.evidence),
        result.summary.failure_category,
        protocol="email",
        interpretation=assess_email_posture(result),
    )
    if len(result.assets) > 1:
        scores = delivery_scores(result.evidence, result.dkim_by_evidence())
        summary = summary.model_copy(update={"delivery_scores": scores})
    return result.model_copy(update={"summary": summary})
