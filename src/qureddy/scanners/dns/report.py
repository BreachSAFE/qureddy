# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS questions → one domain asset → redacted observations and coverage.

An import reports the producer's response states. It performs no DNS queries,
local chain validation or email policy assessment.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.dns import DNSRecord
from qureddy.core.errors import TargetParseError
from qureddy.core.ids import canonicalize_scan_result, scan_id
from qureddy.core.models import Readiness, ScanResult, ScanSummary
from qureddy.core.target_models import DNSDomainTarget
from qureddy.scanners.common.assets import build_domain_asset
from qureddy.scanners.common.dns_evidence import dns_evidence, dns_snapshot_coverage
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.receipts import decode_receipt

if TYPE_CHECKING:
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
    if not isinstance(domain, str) or not domain.isascii():
        raise TargetParseError("expected an ASCII DNS domain name")
    if not isinstance(rows, list) or not 1 <= len(rows) <= _MAX_QUESTIONS:
        raise TargetParseError("expected a dns array with 1 to 256 records")
    try:
        target = DNSDomainTarget.for_domain(domain)
    except ValueError:
        raise TargetParseError("invalid DNS domain name") from None
    return target, _records_for(target.host, rows)


def _records_for(domain: str, rows: list[object]) -> tuple[DNSRecord, ...]:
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
    asset = build_domain_asset(target)
    result = ScanResult(
        target=target,
        assets=(asset,),
        dependencies=(),
        coverage=tuple(dns_snapshot_coverage(records, collector="import", scope="DNS snapshot")),
        evidence=tuple(dns_evidence(records, asset, include_details=True)),
        findings=(),
        scan=build_scan_metadata(
            scan_id=scan_id(target, scanner_name="dns"),
            started_at=started,
            scanner_name="dns",
            status="completed",
            total_attempts=0,
        ),
        summary=ScanSummary(
            target=target.locator,
            finding_count=0,
            readiness=Readiness.UNKNOWN,
            quscore_reason="Saved DNS observations alone cannot establish a DNS grade.",
        ),
    )
    return canonicalize_scan_result(result)
