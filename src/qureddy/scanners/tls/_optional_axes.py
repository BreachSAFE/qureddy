# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Concurrent collection of TLS supplemental evidence."""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TYPE_CHECKING, cast

from qureddy.core.coverage import CoverageReceipt
from qureddy.core.logging import get_logger
from qureddy.core.vocabulary import CoverageState
from qureddy.scanners.tls._scan_failures import target_appears_unreachable
from qureddy.scanners.tls.legacy_probe import (
    INDIVIDUAL_SWEEP_BUDGET_SECONDS,
    MAX_INDIVIDUAL_PROBE_WORKERS,
)

_LEGACY_RESULT_FIELDS = 2

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanTarget
    from qureddy.scanners.tls.scanner import TLSScanner


def _submit_legacy(
    executor: ThreadPoolExecutor,
    scanner: TLSScanner,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    timeout_seconds: int,
    *,
    native_fallback: bool = False,
    runtime: str = "openssl",
    legacy_compat: bool = False,
    probe_executor: ThreadPoolExecutor | None = None,
    probe_deadline: float | None = None,
) -> Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]]:
    return executor.submit(
        scanner._collect_legacy_evidence,  # noqa: SLF001
        target=target,
        asset=asset,
        openssl_path=openssl_path,
        timeout_seconds=timeout_seconds,
        starttls=scanner.starttls,
        native_fallback=native_fallback,
        runtime=runtime,
        legacy_compat=legacy_compat,
        probe_executor=probe_executor,
        probe_deadline=probe_deadline,
    )


def _merge_results(
    evidence: list[Evidence],
    findings: list[Finding],
    modern_result: tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]
    | tuple[list[Evidence], list[Finding]],
    compatibility_result: tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]
    | tuple[list[Evidence], list[Finding]]
    | None,
    compatibility_coverage: CoverageReceipt | None,
    cert_result: tuple[Evidence, tuple[Finding, ...]],
) -> tuple[int, tuple[CoverageReceipt, ...]]:
    modern_evidence, modern_findings, modern_coverage = _legacy_result_parts(modern_result)
    evidence.extend(modern_evidence)
    findings.extend(modern_findings)
    coverage = list(modern_coverage)
    if compatibility_result is not None:
        compatibility_evidence, compatibility_findings, compatibility_receipts = (
            _legacy_result_parts(compatibility_result)
        )
        evidence.extend(compatibility_evidence)
        findings.extend(compatibility_findings)
        coverage.extend(compatibility_receipts)
    if compatibility_coverage is not None:
        coverage.append(compatibility_coverage)
    cert_evidence, cert_findings = cert_result
    evidence.append(cert_evidence)
    findings.extend(cert_findings)
    return len(modern_evidence) + 1, tuple(coverage)


def _legacy_result_parts(
    result: tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]
    | tuple[list[Evidence], list[Finding]],
) -> tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]:
    """Accept the pre-coverage collector return shape for library callers."""
    if len(result) == _LEGACY_RESULT_FIELDS:
        evidence, findings = cast("tuple[list[Evidence], list[Finding]]", result)
        return evidence, findings, ()
    evidence, findings, coverage = cast(
        "tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]", result
    )
    return evidence, findings, coverage


def _submit_optional_futures(
    executor: ThreadPoolExecutor,
    scanner: TLSScanner,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    modern_runtime: str,
    legacy_openssl_path: str | None,
    legacy_runtime: str | None,
    timeout_seconds: int,
    probe_executor: ThreadPoolExecutor,
    probe_deadline: float,
) -> tuple[
    Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]],
    Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]] | None,
    Future[tuple[Evidence, tuple[Finding, ...]]],
]:
    modern_future = _submit_legacy(
        executor,
        scanner,
        target,
        asset,
        openssl_path,
        timeout_seconds,
        runtime=modern_runtime,
        native_fallback=legacy_openssl_path is None,
        probe_executor=probe_executor,
        probe_deadline=probe_deadline,
    )
    cert_future = executor.submit(
        scanner._collect_cert_evidence,  # noqa: SLF001
        target=target,
        asset=asset,
        openssl_path=openssl_path,
        timeout_seconds=timeout_seconds,
        runtime=modern_runtime,
        starttls=scanner.starttls,
    )
    compatibility_future = _submit_compatibility(
        executor,
        scanner,
        target,
        asset,
        legacy_openssl_path,
        legacy_runtime,
        timeout_seconds,
        probe_executor,
        probe_deadline,
    )
    return modern_future, compatibility_future, cert_future


def _submit_compatibility(
    executor: ThreadPoolExecutor,
    scanner: TLSScanner,
    target: ScanTarget,
    asset: Asset,
    legacy_openssl_path: str | None,
    legacy_runtime: str | None,
    timeout_seconds: int,
    probe_executor: ThreadPoolExecutor,
    probe_deadline: float,
) -> Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]] | None:
    if legacy_openssl_path is None or scanner.skip_legacy_openssl:
        return None
    return _submit_legacy(
        executor,
        scanner,
        target,
        asset,
        legacy_openssl_path,
        timeout_seconds,
        runtime=legacy_runtime or "openssl-legacy",
        legacy_compat=True,
        probe_executor=probe_executor,
        probe_deadline=probe_deadline,
    )


def _run_optional_futures(
    scanner: TLSScanner,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    modern_runtime: str,
    legacy_openssl_path: str | None,
    legacy_runtime: str | None,
    timeout_seconds: int,
) -> tuple[
    tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]],
    tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]] | None,
    tuple[Evidence, tuple[Finding, ...]],
]:
    deadline = time.monotonic() + INDIVIDUAL_SWEEP_BUDGET_SECONDS
    with (
        ThreadPoolExecutor(
            max_workers=MAX_INDIVIDUAL_PROBE_WORKERS,
            thread_name_prefix="qureddy-tls-cipher",
        ) as probe_executor,
        ThreadPoolExecutor(max_workers=3, thread_name_prefix="qureddy-tls") as executor,
    ):
        modern, compatibility, cert = _submit_optional_futures(
            executor,
            scanner,
            target,
            asset,
            openssl_path,
            modern_runtime,
            legacy_openssl_path,
            legacy_runtime,
            timeout_seconds,
            probe_executor,
            deadline,
        )
        return modern.result(), compatibility.result() if compatibility else None, cert.result()


def collect_optional_axes(
    scanner: TLSScanner,
    target: ScanTarget,
    asset: Asset,
    openssl_path: str,
    modern_runtime: str,
    legacy_openssl_path: str | None,
    legacy_runtime: str | None,
    timeout_seconds: int,
    evidence: list[Evidence],
    findings: list[Finding],
) -> tuple[int, tuple[CoverageReceipt, ...]]:
    if target_appears_unreachable(evidence):
        get_logger(__name__).info(
            "scan.legacy_and_cert_probes_skipped", reason="target_appears_unreachable"
        )
        return 0, _not_run_coverage(
            modern_runtime,
            legacy_runtime or "openssl-legacy",
            "target_unreachable",
        )
    modern_result, compatibility_result, cert_result = _run_optional_futures(
        scanner,
        target,
        asset,
        openssl_path,
        modern_runtime,
        legacy_openssl_path,
        legacy_runtime,
        timeout_seconds,
    )
    compatibility_coverage = None
    if compatibility_result is None:
        compatibility_coverage = _missing_legacy_coverage(scanner, legacy_runtime)
    return _merge_results(
        evidence,
        findings,
        modern_result,
        compatibility_result,
        compatibility_coverage,
        cert_result,
    )


def _missing_legacy_coverage(scanner: TLSScanner, legacy_runtime: str | None) -> CoverageReceipt:
    """Represent an unavailable or explicitly skipped compatibility runtime."""
    return CoverageReceipt(
        collector="tls.legacy_cipher_sweep",
        runtime=legacy_runtime or "openssl-legacy",
        scope="runtime",
        state=CoverageState.NOT_RUN,
        reason="skipped_by_request" if scanner.skip_legacy_openssl else "runtime_unavailable",
    )


def _not_run_coverage(
    modern_runtime: str, compatibility_runtime: str, reason: str
) -> tuple[CoverageReceipt, ...]:
    """Represent legacy lanes that were not reached as explicit coverage."""
    return tuple(
        CoverageReceipt(
            collector="tls.legacy_cipher_sweep",
            runtime=runtime,
            scope="runtime",
            state=CoverageState.NOT_RUN,
            reason=reason,
        )
        for runtime in (modern_runtime, compatibility_runtime)
    )
