# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""TLS evidence collection helpers shared by the scanner orchestration layer."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt
from qureddy.core.logging import get_logger
from qureddy.core.models import (
    Asset,
    Evidence,
    Finding,
    ProbeRole,
    ScanTarget,
)
from qureddy.core.vocabulary import CoverageState
from qureddy.scanners.tls._evidence import evidence_from_probe
from qureddy.scanners.tls._legacy_findings import (
    cipher_evidence_from_legacy_result,
    evidence_from_legacy_result,
    finding_from_legacy_result,
)
from qureddy.scanners.tls._legacy_protocols import probe_all_legacy_protocols
from qureddy.scanners.tls.openssl_probe import (
    CLASSICAL_GROUP,
    HYBRID_GROUPS,
    PURE_PQ_GROUPS,
    run_classical_probe,
    run_group_probe,
)

if TYPE_CHECKING:
    from qureddy.scanners.tls.connection import StartTLSMode
    from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult
    from qureddy.scanners.tls.scanner import TLSScanner


_GROUP_PROBE_PLAN: tuple[tuple[str, ProbeRole, str], ...] = (
    (HYBRID_GROUPS[0], ProbeRole.HYBRID_READINESS, "tls13_hybrid"),
    *((group, ProbeRole.HYBRID_COVERAGE, "tls13_hybrid") for group in HYBRID_GROUPS[1:]),
    *((group, ProbeRole.PURE_PQ_COVERAGE, "tls13_pure_pq") for group in PURE_PQ_GROUPS),
)


def collect_group_evidence(
    scanner: TLSScanner,
    *,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    runtime: str,
    timeout_seconds: int,
) -> tuple[list[Evidence], int]:
    log = get_logger(__name__)
    evidence: list[Evidence] = []
    probe_count = 0
    for group, role, phase in _GROUP_PROBE_PLAN:
        log.info("probe.phase.start", phase=phase, group=group)
        results = scanner._probe_with_retries(  # noqa: SLF001
            run_group_probe,
            target=target,
            openssl_path=openssl_path,
            timeout_seconds=timeout_seconds,
            group=group,
            starttls=scanner.starttls,
        )
        log.info("probe.phase.complete", phase=phase, group=group)
        probe_count += len(results)
        evidence.extend(
            evidence_from_probe(
                asset=asset,
                probe=result,
                expected_group=group,
                probe_role=role,
                runtime=runtime,
            )
            for result in results
        )
    return evidence, probe_count


def collect_classical_evidence(
    scanner: TLSScanner,
    *,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    runtime: str,
    timeout_seconds: int,
) -> tuple[list[Evidence], int]:
    log = get_logger(__name__)
    log.info("probe.phase.start", phase="tls13_classical")
    results = scanner._probe_with_retries(  # noqa: SLF001
        run_classical_probe,
        target=target,
        openssl_path=openssl_path,
        timeout_seconds=timeout_seconds,
        starttls=scanner.starttls,
    )
    log.info("probe.phase.complete", phase="tls13_classical")
    evidence = [
        evidence_from_probe(
            asset=asset,
            probe=result,
            expected_group=CLASSICAL_GROUP,
            probe_role=ProbeRole.CLASSICAL_CONTROL,
            runtime=runtime,
        )
        for result in results
    ]
    return evidence, len(results)


def collect_legacy_lane(
    *,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    timeout_seconds: int,
    starttls: StartTLSMode | None = None,
    runtime: str = "openssl",
    legacy_compat: bool = False,
    native_fallback: bool = False,
    probe_executor: ThreadPoolExecutor | None = None,
    probe_deadline: float | None = None,
) -> tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]:
    """Enumerate legacy protocols and ciphers without retrying the sweep."""
    log = get_logger(__name__)
    log.info("probe.phase.start", phase="legacy_tls1_tls11_tls12")
    results = probe_all_legacy_protocols(
        openssl_path,
        target.host,
        target.port,
        target.sni,
        timeout_seconds=timeout_seconds,
        starttls=starttls,
        legacy_compat=legacy_compat,
        native_fallback=native_fallback,
        probe_executor=probe_executor,
        probe_deadline=probe_deadline,
    )
    log.info("probe.phase.complete", phase="legacy_tls1_tls11_tls12")
    evidence = [evidence_from_legacy_result(asset, result, runtime=runtime) for result in results]
    findings = [
        finding
        for ev, result in zip(evidence, results, strict=True)
        for finding in finding_from_legacy_result(asset, ev, result, runtime=runtime)
    ]
    for result in results:
        evidence.extend(cipher_evidence_from_legacy_result(asset, result, runtime=runtime))
    coverage = tuple(_legacy_coverage(result, runtime) for result in results)
    return evidence, findings, coverage


def _legacy_coverage(result: LegacyProtocolResult, runtime: str) -> CoverageReceipt:
    """Translate one legacy protocol result into the shared coverage contract."""
    if not result.probe_incomplete:
        state = CoverageState.COMPLETE
        reason = None
    elif result.accepted_ciphers:
        state = CoverageState.PARTIAL
        reason = "probe_timeout_after_observations"
    else:
        state = CoverageState.FAILED
        reason = "probe_timeout_before_observation"
    return CoverageReceipt(
        collector="tls.legacy_cipher_sweep",
        runtime=runtime,
        scope=result.protocol_version,
        state=state,
        reason=reason,
    )
