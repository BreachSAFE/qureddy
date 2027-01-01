# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared ScanResult fixture for projection tests."""

from __future__ import annotations

from datetime import UTC, datetime

from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    FailureCategory,
    Finding,
    ObservationType,
    OpenSSLDependency,
    ProbeCommand,
    ProbeResult,
    Readiness,
    ScanMetadata,
    ScanResult,
    ScanSummary,
    ScanTarget,
    Severity,
)
from qureddy.core.quscore import calculate_quscore


def _build_result(
    *,
    failure_category: FailureCategory | None = None,
    classical_group: str | None = "X25519",
) -> ScanResult:
    """Return a small hybrid/classical result used by output contracts."""
    target = ScanTarget(
        original_input="example.com",
        host="example.com",
        port=443,
        sni="example.com",
        locator="tls://example.com:443",
    )
    asset = Asset(
        id="asset-1",
        asset_type="tls.endpoint",
        locator=target.locator,
        display_name="example.com:443",
        protocol_version="TLSv1.3",
    )
    hybrid_probe = ProbeResult(
        command=ProbeCommand(
            executable="/opt/homebrew/opt/openssl@3.5/bin/openssl",
            args=(
                "s_client",
                "-connect",
                "example.com:443",
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
            ),
            timeout_seconds=30,
        ),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        duration_ms=120,
    )
    classical_probe = ProbeResult(
        command=ProbeCommand(
            executable="/opt/homebrew/opt/openssl@3.5/bin/openssl",
            args=("s_client", "-connect", "example.com:443", "-tls1_3", "-groups", "X25519"),
            timeout_seconds=30,
        ),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        duration_ms=110,
    )
    evidence = (
        Evidence(
            id="ev-hybrid",
            asset_id=asset.id,
            evidence_type="tls.negotiation",
            observation_type=ObservationType.NEGOTIATED,
            source="qureddy.scanners.tls.parse",
            protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group="X25519MLKEM768",
            probe_result=hybrid_probe,
        ),
        Evidence(
            id="ev-classical",
            asset_id=asset.id,
            evidence_type="tls.negotiation",
            observation_type=ObservationType.NEGOTIATED,
            source="qureddy.scanners.tls.parse",
            protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            negotiated_group=classical_group,
            probe_result=classical_probe,
        ),
    )
    findings = (
        Finding(
            id="f-hybrid",
            asset_id=asset.id,
            evidence_ids=("ev-hybrid",),
            rule_id="tls.hybrid.negotiated_pq",
            finding_type="tls.kex.hybrid",
            title="Hybrid",
            description="d",
            severity=Severity.INFO,
            readiness=Readiness.TRANSITIONAL_HYBRID,
            confidence=Confidence.HIGH,
            protocol_version="TLSv1.3",
            negotiated_group="X25519MLKEM768",
        ),
        Finding(
            id="f-classical",
            asset_id=asset.id,
            evidence_ids=("ev-classical",),
            rule_id="tls.classical.negotiated_x25519",
            finding_type="tls.kex.classical",
            title="Classical control",
            description="d",
            severity=Severity.LOW,
            readiness=Readiness.QUANTUM_VULNERABLE,
            confidence=Confidence.HIGH,
            protocol_version="TLSv1.3",
            negotiated_group="X25519",
        ),
    )
    now = datetime(2026, 4, 26, tzinfo=UTC)
    score = calculate_quscore(evidence)
    return ScanResult(
        scan=ScanMetadata(
            scan_id="scan-1",
            started_at=now,
            completed_at=now,
            status="completed",
            total_attempts=2,
        ),
        target=target,
        dependencies=(
            OpenSSLDependency(
                path="/opt/homebrew/opt/openssl@3.5/bin/openssl",
                version="3.5.7",
                supports_tls13_groups=True,
                supports_x25519mlkem768=True,
            ),
        ),
        assets=(asset,),
        evidence=evidence,
        findings=findings,
        summary=ScanSummary(
            target=target.locator,
            finding_count=2,
            highest_severity=Severity.LOW,
            readiness=Readiness.TRANSITIONAL_HYBRID,
            failure_category=failure_category,
            quscore=score,
            quscore_reason=score.limitation if score else None,
        ),
    )
