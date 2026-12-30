# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved or live mail DNS → one asset → redacted observations and coverage.

Snapshot owners stay inside the supplied domain. Live delivery routes are
bound to the recipient's MX before redaction. Neither path contacts an MX.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.dns import DNSRecord
from qureddy.core.dns_inventory import INVENTORY_QUESTIONS
from qureddy.core.dns_score import score_dns
from qureddy.core.errors import TargetParseError
from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.models import FailureCategory, Readiness, ScanResult, ScanSummary
from qureddy.core.target_models import DNSDomainTarget
from qureddy.scanners.common.assets import build_domain_asset
from qureddy.scanners.common.dns_evidence import dns_attempts, dns_collection_coverage, dns_evidence
from qureddy.scanners.common.dns_findings import dns_findings, policy_findings
from qureddy.scanners.common.dns_routes import mail_records
from qureddy.scanners.common.metadata import build_inventory_metadata
from qureddy.scanners.common.receipts import decode_receipt
from qureddy.scanners.common.rollup import highest_severity

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path

_MAX_BYTES = 4 * 1024 * 1024
_MAX_QUESTIONS = 256


def _read_snapshot(path: Path) -> bytes:
    """Bound the read itself, including when a file grows after the regular-file check."""
    try:
        if not path.is_file():
            raise TargetParseError("expected a regular DNS snapshot file")
        with path.open("rb") as stream:
            raw = stream.read(_MAX_BYTES + 1)
    except OSError, ValueError:
        raise TargetParseError("cannot read DNS snapshot file") from None
    if len(raw) > _MAX_BYTES:
        raise TargetParseError("DNS snapshot exceeds 4 MiB")
    return raw


def _parse_snapshot(raw: bytes) -> tuple[DNSDomainTarget, tuple[DNSRecord, ...]]:
    """Accept exactly the DNS envelope. Keep parser errors and raw values private."""
    try:
        data = decode_receipt(raw)
    except ValueError:
        raise TargetParseError("expected a UTF-8 DNS snapshot without duplicate fields") from None
    if data.keys() != {"domain", "dns"}:
        raise TargetParseError("expected only domain and dns fields in the DNS snapshot")
    domain, rows = data["domain"], data["dns"]
    target = _domain(domain)
    if not isinstance(rows, list) or not 1 <= len(rows) <= _MAX_QUESTIONS:
        raise TargetParseError("expected a dns array with 1 to 256 records")
    return target, _records_for(target.host, rows)


def _domain(domain: object) -> DNSDomainTarget:
    if not isinstance(domain, str) or not domain.isascii():
        raise TargetParseError("expected an ASCII DNS domain name")
    try:
        return DNSDomainTarget.for_domain(domain)
    except ValueError:
        raise TargetParseError("invalid DNS domain name") from None


def _records_for(domain: str, rows: Sequence[object]) -> tuple[DNSRecord, ...]:
    """Bind normalized questions to the domain before deriving temporary evidence IDs."""
    records = []
    seen: set[tuple[str, str]] = set()
    for index, row in enumerate(rows, start=1):
        try:
            record = DNSRecord.model_validate(row)
        except ValueError, OverflowError:
            raise TargetParseError(f"invalid DNS record at position {index}") from None
        if record.name != domain and not record.name.endswith(f".{domain}"):
            raise TargetParseError("DNS owner must be the snapshot domain or a subdomain")
        question = record.name, record.rrtype
        if question in seen:
            raise TargetParseError("duplicate DNS question in snapshot")
        seen.add(question)
        records.append(record)
    return tuple(records)


def import_dns(path: Path) -> ScanResult:
    """A valid import completes even when every source lookup failed."""
    started = datetime.now(UTC)
    target, records = _parse_snapshot(_read_snapshot(path))
    return _report(target, records, started, resolved=False)


def check_dns(domain: str) -> ScanResult:
    """Keep the requested recipient as the asset even when a provider handles delivery."""
    started = datetime.now(UTC)
    target = _domain(domain)
    return _report(target, mail_records(target.host), started, resolved=True)


def _report(
    target: DNSDomainTarget, records: tuple[DNSRecord, ...], started: datetime, *, resolved: bool
) -> ScanResult:
    """A live lookup failure and a successful import of failure evidence are distinct."""
    asset = build_domain_asset(target)
    collector, scope = ("DNS", "Mail records") if resolved else ("import", "DNS snapshot")
    if any(row.rrtype in INVENTORY_QUESTIONS for row in records):
        scope = "Mail records and DNSSEC inventory"
    # Optional inventory cannot turn a complete policy collection failure into a success.
    failed = resolved and not any(
        row.usable_response for row in records if row.rrtype not in INVENTORY_QUESTIONS
    )
    failure = FailureCategory.TARGET_SCAN_FAILED if failed else None
    evidence = tuple(dns_evidence(records, asset))
    findings = tuple(dns_findings(evidence, resolved=resolved, recipient=target.host))
    score = score_dns(target.host, evidence, live=resolved)
    findings += tuple(policy_findings(score, evidence))
    result = ScanResult(
        target=target,
        assets=(asset,),
        dependencies=(),
        coverage=tuple(dns_collection_coverage(records, collector=collector, scope=scope)),
        evidence=evidence,
        findings=findings,
        scan=build_inventory_metadata(
            target, started, failure, attempts=dns_attempts(records) if resolved else 0
        ),
        summary=ScanSummary(
            target=target.locator,
            finding_count=len(findings),
            highest_severity=highest_severity(list(findings)),
            # Policy publication has no endpoint key exchange to classify.
            readiness=Readiness.NOT_APPLICABLE,
            failure_category=failure,
            quscore=score,
            quscore_reason=score.reason,
        ),
    )
    return canonicalize_scan_result(result)
