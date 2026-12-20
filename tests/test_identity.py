# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression tests for stable asset identity and run-unique scan identity.

ScanTarget -> asset_id(target) -> stable logical asset
          -> scan_id(target) -> unique execution
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from qureddy.core.ids import (
    asset_id,
    canonical_asset_identity,
    canonicalize_scan_result,
    evidence_identity_hash,
    finding_identity_hash,
    scan_id,
)
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    Finding,
    Readiness,
    ScanMetadata,
    ScanResult,
    ScanSummary,
    Severity,
)
from qureddy.core.targets import parse_target
from qureddy.core.vocabulary import ObservationType
from qureddy.scanners.common.posture import build_scan_summary


def test_same_logical_endpoint_has_stable_asset_id() -> None:
    first = parse_target("example.com:443")
    second = parse_target("example.com:443")

    assert asset_id(first) == asset_id(second)
    assert asset_id(first).startswith("qr-asset-tls-example-com-443-")


def test_asset_identity_changes_with_sni_but_ignores_execution_time() -> None:
    target = parse_target("192.0.2.10:443", sni_override="example.com")
    other_sni = parse_target("192.0.2.10:443", sni_override="other.example")

    assert asset_id(target) != asset_id(other_sni)
    assert "192.0.2.10" in canonical_asset_identity(target)


def test_scan_id_is_target_hint_with_unique_high_entropy_suffix() -> None:
    target = parse_target("example.com:443")

    first = scan_id(target, scanner_name="tls")
    second = scan_id(target, scanner_name="tls")

    assert first.startswith("qr-scan-tls-example-com-443-")
    assert second.startswith("qr-scan-tls-example-com-443-")
    assert first != second
    assert len(first.rsplit("-", 1)[-1]) == 20


def test_wallet_subject_contributes_to_asset_identity() -> None:
    first = parse_target("mempool.space:443")
    first = first.model_copy(update={"scheme": "btc", "subject": "bc1qfirst"})
    second = first.model_copy(update={"subject": "bc1qsecond"})

    assert asset_id(first) != asset_id(second)


def test_evidence_hash_is_stable_for_same_observed_fact() -> None:
    first = Evidence(
        id="ev-old-a",
        asset_id="qr-asset-example",
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        source="qureddy.scanners.tls.parse",
        protocol="tls",
        protocol_version="TLSv1.3",
        algorithm="X25519MLKEM768",
    )
    second = first.model_copy(update={"id": "ev-old-b"})

    assert evidence_identity_hash(first) == evidence_identity_hash(second)


def test_finding_hash_excludes_supporting_evidence_ids() -> None:
    first = Finding(
        id="finding-old-a",
        asset_id="qr-asset-example",
        evidence_ids=("ev-a",),
        rule_id="tls.hybrid.negotiated_pq",
        finding_type="tls.hybrid",
        title="hybrid",
        description="hybrid",
        severity=Severity.INFO,
        readiness=Readiness.TRANSITIONAL_HYBRID,
        confidence=Confidence.HIGH,
        protocol="tls",
        algorithm="X25519MLKEM768",
    )
    second = first.model_copy(update={"evidence_ids": ("ev-b",)})

    assert finding_identity_hash(first) == finding_identity_hash(second)


def test_canonicalize_scan_result_remaps_finding_evidence_links() -> None:
    target = parse_target("example.com:443")
    asset = Asset(
        id=asset_id(target),
        asset_type="tls.endpoint",
        locator=target.locator,
        display_name="example.com:443",
    )
    evidence = Evidence(
        id="ev-old",
        asset_id=asset.id,
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        source="test",
        protocol="tls",
    )
    finding = Finding(
        id="finding-old",
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id="tls.test.observation",
        finding_type="tls.test",
        title="test",
        description="test",
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
    )
    result = ScanResult(
        scan=ScanMetadata(
            scan_id="qr-scan-test",
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            completed_at=datetime(2026, 1, 1, tzinfo=UTC),
            status="completed",
        ),
        target=target,
        dependencies=(),
        assets=(asset,),
        evidence=(evidence,),
        findings=(finding,),
        summary=build_scan_summary(target, [finding], [evidence], None, protocol="tls"),
    )

    canonical = canonicalize_scan_result(result)

    assert canonical.assets[0].identity_hash is not None
    assert canonical.evidence[0].id.startswith("qr-ev-")
    assert canonical.findings[0].id.startswith("qr-finding-")
    assert canonical.findings[0].finding_hash == finding_identity_hash(canonical.findings[0])
    assert canonical.findings[0].evidence_ids == (canonical.evidence[0].id,)
    assert canonical.summary.interpretation.evidence_refs == canonical.findings[0].evidence_ids
    assert canonicalize_scan_result(canonical).summary == canonical.summary

    broken = result.model_copy(update={"findings": (), "evidence": ()})
    with pytest.raises(ValueError, match="summary references unknown evidence"):
        canonicalize_scan_result(broken)


def test_canonicalize_rejects_unknown_evidence_reference() -> None:
    target = parse_target("example.com:443")
    finding = Finding(
        id="finding-old",
        asset_id="asset",
        evidence_ids=("missing",),
        rule_id="tls.test.observation",
        finding_type="tls.test",
        title="test",
        description="test",
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
    )
    result = ScanResult(
        scan=ScanMetadata(
            scan_id="qr-scan-test",
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            completed_at=datetime(2026, 1, 1, tzinfo=UTC),
            status="completed",
        ),
        target=target,
        dependencies=(),
        assets=(),
        evidence=(),
        findings=(finding,),
        summary=ScanSummary(
            target=target.locator,
            finding_count=1,
            readiness=Readiness.NOT_APPLICABLE,
        ),
    )

    with pytest.raises(ValueError, match="unknown evidence"):
        canonicalize_scan_result(result)


def test_canonicalize_rejects_conflicting_asset_hash() -> None:
    target = parse_target("example.com:443")
    asset = Asset(
        id=asset_id(target),
        identity_hash="0" * 64,
        asset_type="tls.endpoint",
        locator=target.locator,
        display_name="example.com:443",
    )
    result = ScanResult(
        scan=ScanMetadata(
            scan_id="qr-scan-test",
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            completed_at=datetime(2026, 1, 1, tzinfo=UTC),
            status="completed",
        ),
        target=target,
        dependencies=(),
        assets=(asset,),
        evidence=(),
        findings=(),
        summary=ScanSummary(
            target=target.locator,
            finding_count=0,
            readiness=Readiness.NOT_APPLICABLE,
        ),
    )

    with pytest.raises(ValueError, match="conflicting identity_hash"):
        canonicalize_scan_result(result)


def test_canonicalize_keeps_duplicate_observations_distinct() -> None:
    target = parse_target("example.com:443")
    asset = Asset(
        id=asset_id(target),
        asset_type="tls.endpoint",
        locator=target.locator,
        display_name="example.com:443",
    )
    evidence = Evidence(
        id="ev-one",
        asset_id=asset.id,
        evidence_type="tls.cipher",
        observation_type=ObservationType.OFFERED,
        source="test",
        protocol="tls",
        algorithm="RC4-MD5",
    )
    duplicate = evidence.model_copy(update={"id": "ev-two"})
    finding = Finding(
        id="finding-old",
        asset_id=asset.id,
        evidence_ids=(evidence.id, duplicate.id),
        rule_id="tls.transport.weak",
        finding_type="cipher",
        title="weak",
        description="weak",
        severity=Severity.CRITICAL,
        readiness=Readiness.CLASSICALLY_WEAK,
        confidence=Confidence.HIGH,
    )
    result = ScanResult(
        scan=ScanMetadata(
            scan_id="qr-scan-test",
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            completed_at=datetime(2026, 1, 1, tzinfo=UTC),
            status="completed",
        ),
        target=target,
        dependencies=(),
        assets=(asset,),
        evidence=(evidence, duplicate),
        findings=(finding,),
        summary=ScanSummary(
            target=target.locator, finding_count=1, readiness=Readiness.CLASSICALLY_WEAK
        ),
    )

    canonical = canonicalize_scan_result(result)

    assert canonical.evidence[0].identity_hash == canonical.evidence[1].identity_hash
    assert canonical.evidence[0].id != canonical.evidence[1].id
    assert canonical.evidence[1].id.endswith("-dup-02")
    assert len(canonical.findings[0].evidence_ids) == 2
