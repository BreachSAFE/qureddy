# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Generic failure result builder shared by all scanners.

This module extracts the common pattern for building a ScanResult when a
probe cannot proceed: local capability missing, target unreachable, parse
failure, etc. The pattern was duplicated across TLS, SSH, and IKE scanners.

Usage:
    result = build_failure_result(
        target=scan_target,
        failure_category=FailureCategory.TARGET_CONNECT_FAILED,
        protocol="ssh",
        evidence_type="ssh.kex",
        source="qureddy.scanners.ssh.probe",
        note="connection refused",
        scanner_name="ssh",
    )
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.ids import canonicalize_scan_result, new_id, scan_id
from qureddy.core.models import (
    Evidence,
    FailureCategory,
    ObservationType,
    ScanResult,
)
from qureddy.scanners.common.assets import build_endpoint_asset
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.posture import build_scan_summary

if TYPE_CHECKING:
    from qureddy.core.models import OpenSSLDependency, ScanTarget


def build_failure_result(
    target: ScanTarget,
    failure_category: FailureCategory,
    *,
    protocol: str,
    evidence_type: str,
    source: str,
    note: str,
    scanner_name: str,
    dependencies: tuple[OpenSSLDependency, ...] = (),
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
    total_attempts: int = 0,
) -> ScanResult:
    """Build a structured ScanResult for a probe failure.

    This is the canonical failure result builder. It creates:
    - A single NOT_TESTABLE evidence record carrying the failure_category
    - An empty findings list (no classification possible)
    - A summary with the failure_category propagated

    Args:
        target: The scan target (host:port).
        failure_category: The typed failure (e.g. TARGET_CONNECT_FAILED).
        protocol: Protocol identifier (tls, ssh, ike).
        evidence_type: Evidence type (e.g. ssh.kex, tls.scan).
        source: Fully-qualified source (e.g. qureddy.scanners.ssh.probe).
        note: Human-readable error message for the notes field.
        scanner_name: Scanner identifier for metadata (tls, ssh, ike).
        dependencies: Optional dependency records (e.g. OpenSSL capability).
        started_at: Scan start time (defaults to now).
        completed_at: Scan completion time (defaults to now).
        total_attempts: Number of probe attempts made.

    Returns:
        A canonicalized ScanResult with the failure recorded.
    """
    started = started_at or datetime.now(UTC)
    completed = completed_at or datetime.now(UTC)
    asset = build_endpoint_asset(
        target, asset_type=f"{protocol}.endpoint", protocol=protocol
    )
    evidence = Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type=evidence_type,
        observation_type=ObservationType.NOT_TESTABLE,
        source=source,
        protocol=protocol,
        failure_category=failure_category,
        notes=(note,),
    )
    return canonicalize_scan_result(
        ScanResult(
            scan=build_scan_metadata(
                scan_id=scan_id(target, scanner_name=scanner_name),
                started_at=started,
                scanner_name=scanner_name,
                status=failure_category.value,
                total_attempts=total_attempts,
                completed_at=completed,
            ),
            target=target,
            dependencies=dependencies,
            assets=(asset,),
            evidence=(evidence,),
            findings=(),
            summary=build_scan_summary(
                target,
                [],
                [evidence],
                failure_category,
                protocol=protocol,
            ),
        )
    )
