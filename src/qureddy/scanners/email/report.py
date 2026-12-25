# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved message or receipt → domain-bound observations → canonical ScanResult.

Only a saved verifier receipt can report a result. Import never promotes a session or
a domain statistic into a claim about all routes, messages or keys.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from qureddy.core.email import DKIMSignature, EmailReceipt, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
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
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.rollup import highest_severity, scan_nist_quantum_security_levels
from qureddy.scanners.email.coverage import email_coverage, postmaster_description
from qureddy.scanners.email.dkim import signature_record
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.postmaster import PostmasterExport

if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import BinaryIO

    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.email import MailDelivery
    from qureddy.core.email_policy import MailRoute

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


def _read_receipt(path: Path | BinaryIO) -> EmailReceipt:
    """Only an explicit receipt file can supply trusted verifier statements."""
    if isinstance(path, Path):
        if not path.is_file():
            raise TargetParseError("expected a regular .eml or JSON file")
        with path.open("rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
        message = path.suffix.lower() == ".eml"
    else:
        raw = path.read(_MAX_BYTES + 1)
        message = True
    if not raw:
        raise TargetParseError("supply a .eml or JSON file, or pipe a message to stdin")
    if len(raw) > _MAX_BYTES:
        raise TargetParseError("email input exceeds 4 MiB")
    return parse_message(raw) if message else _parse_receipt(raw)


def _target(receipt: EmailReceipt, domain: str | None) -> EmailDomainTarget:
    """Bind all sources to the author or provider, never to a delegated DKIM signer."""
    author = receipt.local.context().author_domain if receipt.local else None
    google = receipt.postmaster
    if receipt.local is None and not (google and google.supplied):
        raise TargetParseError("no email evidence supplied")
    requested = domain or author or (google.domain if google else None)
    if not requested:
        raise TargetParseError("missing author or Postmaster domain")
    host = requested.lower().removesuffix(".")
    if (google and google.domain.lower() != host) or (author and author.lower() != host):
        raise TargetParseError("domain mismatch")
    return EmailDomainTarget(host=host, original_input=requested, locator=f"email://{host}")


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
            source="DKIM signature header"
            if sig.verdict == "unchecked"
            else "Imported DKIM verifier receipt",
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
    negotiation = session if session and session.has_negotiation else None
    return Evidence(
        id="mail-delivery",
        asset_id=asset.id,
        protocol="tls" if negotiation else "email",
        evidence_type="tls.negotiation" if negotiation else "email.delivery",
        observation_type=ObservationType.NEGOTIATED if negotiation else ObservationType.OBSERVED,
        source="Imported SMTP session" if session else "Imported message context",
        email=local.context(),
        protocol_version=negotiation.tls if negotiation else None,
        cipher_suite=negotiation.cipher if negotiation else None,
        negotiated_group=negotiation.group if negotiation else None,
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
        facts.append(
            f"Receiver {policy.authserv_id} reported SPF {policy.receiver_spf or 'unknown'}, "
            f"DMARC {policy.receiver_dmarc or 'unknown'} and "
            f"disposition {policy.receiver_disposition or 'unknown'}."
        )
    if route := local.route:
        facts.append(_route_description(route))
    return " ".join(facts)


def _route_description(route: MailRoute) -> str:
    return (
        f"Recorded MX {route.mx} for {route.recipient_domain}. "
        f"MTA-STS retrieval {route.sts_fetch or 'unknown'}, "
        f"DNSSEC {route.dnssec or 'unknown'}, TLSA {route.tlsa or 'unknown'}."
    )


def _session_record(local: MailDelivery, asset: Asset, evidence: Evidence) -> Finding:
    """Attribute transport only when this message has a saved session."""
    session = local.transport
    detail = "No SMTP session supplied. Transport security is unknown."
    if session:
        detail = f"One saved SMTP session. {session.outcome_label}."
        if evidence.evidence_type == "tls.negotiation":
            detail += f" Key exchange group {evidence.negotiated_group or 'unreported'}."
    rule = "email.smtp.session" if session else "email.delivery"
    return Finding(
        id="mail-context",
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=rule,
        finding_type=rule,
        title=f"SMTP session · {asset.display_name} · {session.outcome_label}"
        if session
        else f"Mail delivery · {asset.display_name}",
        description=_delivery_description(local, detail),
        severity=Severity.INFO,
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol=evidence.protocol,
        protocol_version=evidence.protocol_version,
        negotiated_group=evidence.negotiated_group,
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
            yield signature_record(data, asset, item.id)
        elif isinstance(data, DeliveryContext) and local is not None:
            yield _session_record(local, asset, item)
        elif isinstance(data, PostmasterReport) and (
            data.compliance or data.verdicts or data.daily
        ):
            yield Finding(
                id="postmaster-report",
                asset_id=asset.id,
                evidence_ids=(item.id,),
                rule_id="email.postmaster",
                finding_type="email.postmaster",
                title=f"Postmaster report · {data.domain}",
                description=postmaster_description(data, coverage),
                severity=Severity.INFO,
                readiness=Readiness.UNKNOWN,
                confidence=Confidence.MEDIUM,
                protocol="email",
            )


def import_email(domain: str | None, path: Path | BinaryIO) -> ScanResult:
    """Import one bounded message or saved report through the same evidence pipeline."""
    started = datetime.now(UTC)
    receipt = _read_receipt(path)
    target = _target(receipt, domain)
    asset = Asset(
        id=asset_id(target),
        asset_type="email.domain",
        locator=target.locator,
        display_name=target.host,
        protocol="email",
    )
    evidence = tuple(_observations(receipt, asset))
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
    summary = result.summary.model_copy(
        update={
            "nist_quantum_security_levels": categories,
            "nist_quantum_security_level_max": max(categories) if categories else None,
        }
    )
    return result.model_copy(update={"summary": summary})
