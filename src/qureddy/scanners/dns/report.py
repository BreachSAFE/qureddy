# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Snapshot or local DNS questions → one asset → redacted observations and coverage.

Only an explicit internal domain can select the configured loopback service.
File imports never query DNS. Neither route evaluates mail policy.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.dns import DNSRecord
from qureddy.core.errors import TargetParseError
from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.models import FailureCategory, Readiness, ScanResult, ScanSummary
from qureddy.core.target_models import DNSDomainTarget
from qureddy.scanners.common.assets import build_domain_asset
from qureddy.scanners.common.dns_evidence import dns_collection_coverage, dns_evidence
from qureddy.scanners.common.dns_findings import dns_findings
from qureddy.scanners.common.dns_local import local_mail_records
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
    return _report(target, records, started, local=False)


def check_local_dns(domain: str) -> ScanResult:
    """Ask only the configured loopback service for an exact internal mail domain."""
    started = datetime.now(UTC)
    target = _domain(domain)
    records = _records_for(target.host, local_mail_records(target.host))
    return _report(target, records, started, local=True)


def _report(
    target: DNSDomainTarget, records: tuple[DNSRecord, ...], started: datetime, *, local: bool
) -> ScanResult:
    """Preserve failed local questions without treating a valid snapshot as a failed run."""
    asset = build_domain_asset(target)
    collector, scope = ("DNS", "Local mail records") if local else ("import", "DNS snapshot")
    failed = local and not any(row.usable_response for row in records)
    failure = FailureCategory.TARGET_SCAN_FAILED if failed else None
    source = "Local" if local else "Saved"
    evidence = tuple(dns_evidence(records, asset))
    findings = tuple(dns_findings(evidence, resolved=local))
    result = ScanResult(
        target=target,
        assets=(asset,),
        dependencies=(),
        coverage=tuple(dns_collection_coverage(records, collector=collector, scope=scope)),
        evidence=evidence,
        findings=findings,
        scan=build_inventory_metadata(
            target, started, failure, attempts=len(records) if local else 0
        ),
        summary=ScanSummary(
            target=target.locator,
            finding_count=len(findings),
            highest_severity=highest_severity(list(findings)),
            readiness=Readiness.UNKNOWN,
            failure_category=failure,
            quscore_reason=(
                "No usable responses from the configured local DNS service."
                if failed
                else f"{source} DNS observations alone cannot establish a DNS grade."
            ),
        ),
    )
    return canonicalize_scan_result(result)
