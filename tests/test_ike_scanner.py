# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Hermetic orchestration tests for the IKE scanner."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from qureddy.core.contracts import (
    CollectionFailure,
    CollectionFailureKind,
    ScanSource,
    SourceKind,
)
from qureddy.core.models import (
    Confidence,
    Evidence,
    ExternalToolDependency,
    FailureCategory,
    ObservationType,
)
from qureddy.core.targets import parse_ike_target
from qureddy.scanners.common.process import ProcessOutput
from qureddy.scanners.ike.adapter import IkeScanAdapter, _output_failure_category
from qureddy.scanners.ike.scanner import (
    IKEScanner,
    _collection_failure_category,
    _probe_plan,
    _scan_source,
    _scan_status,
    _summary_failure,
    scan_ike,
)
from qureddy.scanners.ike.types import IKEMode
from tests._cbom_fixtures import _render


def _tool(tmp_path: Path, output: str = "") -> str:
    script = tmp_path / "ike_scan_scanner_fixture.py"
    script.write_text(
        "import sys\n"
        "if '--version' in sys.argv:\n"
        "    print('ike-scan 1.9.5')\n"
        "    raise SystemExit\n"
        f"print({output!r})\n"
    )
    if os.name == "nt":
        path = tmp_path / "ike-scan-scanner-fixture.cmd"
        path.write_text(f'@"{sys.executable}" "{script}" %*\n')
        return str(path)
    path = tmp_path / "ike-scan-scanner-fixture"
    path.write_text(f"#!{sys.executable}\n{script.read_text()}")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def _evidence(
    evidence_type: str,
    observation: ObservationType,
    category: FailureCategory | None = None,
) -> Evidence:
    return Evidence(
        id=f"ev-{evidence_type}",
        asset_id="asset-1",
        evidence_type=evidence_type,
        observation_type=observation,
        source="fixture",
        protocol="ike",
        confidence=Confidence.LOW,
        failure_category=category,
    )


def test_scanner_and_collector_run_real_adapter(tmp_path: Path) -> None:
    output = "Handshake returned (1 transforms) Encr=AES KeyLength=256 Group=14:modp2048"
    scanner = IKEScanner(IkeScanAdapter(_tool(tmp_path, output)))
    target = parse_ike_target("127.0.0.1")

    result = scanner.scan(target, timeout_seconds=1)
    collected = scanner.collect(
        ScanSource(kind=SourceKind.ENDPOINT, protocol="ike", locator=target.locator),
        timeout_seconds=1,
    )

    assert result.scan.status == "completed"
    assert result.scan.total_attempts == 3
    assert result.assets[0].asset_type == "ike.endpoint"
    assert collected.scan_result is not None
    assert collected.scan_result.evidence
    assert collected.scan_result.scan.provenance is not None


def test_scanner_does_not_render_reported_transforms_as_negotiated(tmp_path: Path) -> None:
    output = "Handshake returned (1 transforms) Encr=AES Group=2:1024-bit_MODP_group"
    result = IKEScanner(IkeScanAdapter(_tool(tmp_path, output))).scan(
        parse_ike_target("127.0.0.1"), timeout_seconds=1
    )

    posture = result.summary.interpretation
    assert posture is not None
    evaluation = posture.display.evaluation
    transform = next(e for e in result.evidence if e.evidence_type == "ike.dh_group")
    assert transform.key_bits == 1024
    assert transform.classical_security_level == 80
    assert transform.nist_quantum_security_level == 0
    assert transform.oid is None
    assert "ike_classical_kex_offered" in posture.reason_codes
    assert "classical_kex_negotiated" not in posture.reason_codes
    assert posture.recommended_action == evaluation.recommended_action
    assert "Migrate clients and peers to IKEv2" in posture.recommended_action
    assert "verify connectivity, then disable IKEv1" in posture.recommended_action
    assert "authentication" in evaluation.summary
    assert all("negotiated" not in fact.casefold() for fact in evaluation.observed_facts)
    assert "IKE weak algorithm offered: 1024-bit_MODP_group" in evaluation.observed_facts


def test_collector_ignores_unsupported_source() -> None:
    collected = IKEScanner().collect(
        ScanSource(kind=SourceKind.STATIC_INVENTORY, protocol="ike", locator="inventory"),
        timeout_seconds=1,
    )
    assert collected.failure is not None
    assert collected.failure.kind is CollectionFailureKind.UNSUPPORTED
    assert not collected.scan_result


def test_missing_tool_and_silent_tool_have_stable_status(tmp_path: Path) -> None:
    target = parse_ike_target("127.0.0.1")
    missing = IKEScanner(IkeScanAdapter("definitely-missing-ike-scan")).scan(
        target, timeout_seconds=1
    )
    silent = scan_ike(target, timeout_seconds=1, binary_name=_tool(tmp_path))
    assert missing.scan.status == FailureCategory.LOCAL_IKE_SCAN_MISSING.value
    assert silent.scan.status == "no_response"


def test_ike_scan_dns_failure_is_target_failure() -> None:
    output = ProcessOutput(
        return_code=1,
        stdout=b"",
        stderr=(
            b'WARNING: gethostbyname failed for "vpn.example" - target ignored\n'
            b"ERROR: No hosts to process.\n"
        ),
        duration_ms=3,
    )

    assert _output_failure_category(output) is FailureCategory.TARGET_CONNECT_FAILED


def test_ike_scan_preserves_tool_diagnostic_in_probe_excerpt(tmp_path: Path) -> None:
    script = tmp_path / "ike_scan_dns_failure.py"
    script.write_text(
        "import sys\n"
        "if '--version' in sys.argv:\n"
        "    print('ike-scan 1.9.5')\n"
        "else:\n"
        "    print('WARNING: gethostbyname failed for \\\"vpn.example\\\"', file=sys.stderr)\n"
        "    print('ERROR: No hosts to process.', file=sys.stderr)\n"
        "    raise SystemExit(1)\n"
    )
    if os.name == "nt":
        binary = tmp_path / "ike-scan-dns-failure.cmd"
        binary.write_text(f'@"{sys.executable}" "{script}" %*\n')
    else:
        binary = tmp_path / "ike-scan-dns-failure"
        binary.write_text(f"#!{sys.executable}\n{script.read_text()}")
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    target = parse_ike_target("vpn.example")
    source = _scan_source(
        target, asset_id="asset-1", mode=IKEMode.IKEV1_MAIN, port=500, nat_t=False
    )

    collected = IkeScanAdapter(str(binary)).run(source, timeout_seconds=1)

    assert collected.evidence[0].probe_result is not None
    assert "gethostbyname failed" in collected.evidence[0].probe_result.stderr_excerpt
    assert collected.evidence[0].failure_category is FailureCategory.TARGET_CONNECT_FAILED


def test_nat_t_plan_deduplicates_responding_modes(tmp_path: Path) -> None:
    output = "Handshake returned (1 transforms) Encr=AES Group=14:modp2048"
    target = parse_ike_target("127.0.0.1")
    result = IKEScanner(IkeScanAdapter(_tool(tmp_path, output)), nat_t=True).scan(
        target, timeout_seconds=1
    )
    assert result.scan.total_attempts == 3
    assert all("transport=nat_t" in record.notes for record in result.evidence)


def test_shutdown_requested_stops_ike_probe_plan_before_first_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cooperative shutdown must not start another external IKE probe."""
    monkeypatch.setattr("qureddy.scanners.ike.scanner.shutdown_requested", lambda: True)

    result = IKEScanner().scan(parse_ike_target("vpn.example"), timeout_seconds=1)

    assert result.scan.total_attempts == 0
    assert not result.evidence


def test_probe_plans_and_sources_cover_transport_shapes() -> None:
    direct = parse_ike_target("vpn.example")
    natt = parse_ike_target("vpn.example:4500")
    ipv6 = parse_ike_target("[2001:db8::1]")

    assert len(_probe_plan(direct, nat_t=False)) == 3
    assert len(_probe_plan(direct, nat_t=True)) == 6
    assert len(_probe_plan(natt, nat_t=True)) == 3
    source = _scan_source(ipv6, asset_id="asset-1", mode=IKEMode.IKEV2, port=500, nat_t=False)
    assert source.locator == "ike://[2001:db8::1]:500"
    assert source.metadata["mode"] == "ikev2"


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        (CollectionFailureKind.TIMEOUT, FailureCategory.IKE_PROBE_TIMEOUT),
        (CollectionFailureKind.MALFORMED, FailureCategory.IKE_OUTPUT_MALFORMED),
        (CollectionFailureKind.UNAVAILABLE, FailureCategory.LOCAL_IKE_SCAN_MISSING),
        (CollectionFailureKind.EXECUTION, FailureCategory.LOCAL_IKE_SCAN_BROKEN),
        (CollectionFailureKind.UNSUPPORTED, FailureCategory.IKE_OUTPUT_MALFORMED),
    ],
)
def test_collection_failure_mapping(kind: CollectionFailureKind, expected: FailureCategory) -> None:
    failure = CollectionFailure(kind=kind, message="fixture")
    assert _collection_failure_category(failure) is expected


def test_summary_failure_and_status_precedence() -> None:
    observed = _evidence("ike.mode.responded", ObservationType.OBSERVED)
    silent = _evidence(
        "ike.mode.no_response", ObservationType.NOT_TESTABLE, FailureCategory.IKE_PROBE_TIMEOUT
    )
    notify = _evidence("ike.notify", ObservationType.OBSERVED)
    clean_dependency = ExternalToolDependency(name="ike-scan")
    missing_dependency = ExternalToolDependency(
        name="ike-scan", failure_category=FailureCategory.LOCAL_IKE_SCAN_MISSING
    )

    assert (
        _summary_failure(
            [observed], [FailureCategory.IKE_PROBE_TIMEOUT], dependency=clean_dependency
        )
        is None
    )
    assert _summary_failure([], [], dependency=clean_dependency) is None
    assert (
        _summary_failure([], [], dependency=missing_dependency)
        is FailureCategory.LOCAL_IKE_SCAN_MISSING
    )
    assert (
        _summary_failure([silent], [FailureCategory.IKE_PROBE_TIMEOUT], dependency=clean_dependency)
        is FailureCategory.IKE_PROBE_TIMEOUT
    )
    assert _collection_failure_category(None) is None
    assert _scan_status([], FailureCategory.IKE_PROBE_TIMEOUT) == "ike_probe_timeout"
    assert _scan_status([notify], None) == "notified"
    assert _scan_status([observed], None) == "completed"
    assert _scan_status([silent], None) == "no_response"


def test_ike_transform_metadata_matches_the_cbom_without_rating_a_prf_as_a_hash(
    tmp_path: Path,
) -> None:
    output = "Handshake returned (1 transforms) Encr=3DES Prf=SHA1 Group=2:modp1024"
    result = IKEScanner(IkeScanAdapter(_tool(tmp_path, output))).scan(
        parse_ike_target("127.0.0.1"), timeout_seconds=1
    )
    components = {component["name"]: component for component in _render(result)["components"]}
    for name, strength in (("3DES", 112), ("SHA1", None), ("modp1024", 80)):
        record = next(item for item in result.evidence if item.algorithm == name)
        props = components[name]["cryptoProperties"]["algorithmProperties"]
        assert record.nist_quantum_security_level == props["nistQuantumSecurityLevel"] == 0
        assert record.classical_security_level == props.get("classicalSecurityLevel") == strength
        assert record.oid is None
    legacy = next(item for item in result.findings if item.algorithm == "3DES")
    assert legacy.classical_security_level == 112
    assert legacy.nist_quantum_security_level == 0
