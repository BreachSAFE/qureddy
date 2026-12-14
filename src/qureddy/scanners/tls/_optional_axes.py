# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Concurrent collection of TLS supplemental evidence."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from typing import TYPE_CHECKING

from qureddy.core.logging import get_logger
from qureddy.scanners.tls._scan_failures import target_appears_unreachable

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
) -> Future[tuple[list[Evidence], list[Finding]]]:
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
    )


def _merge_results(
    evidence: list[Evidence],
    findings: list[Finding],
    modern_result: tuple[list[Evidence], list[Finding]],
    compatibility_result: tuple[list[Evidence], list[Finding]] | None,
    cert_result: tuple[Evidence, tuple[Finding, ...]],
) -> int:
    modern_evidence, modern_findings = modern_result
    evidence.extend(modern_evidence)
    findings.extend(modern_findings)
    if compatibility_result is not None:
        compatibility_evidence, compatibility_findings = compatibility_result
        evidence.extend(compatibility_evidence)
        findings.extend(compatibility_findings)
    cert_evidence, cert_findings = cert_result
    evidence.append(cert_evidence)
    findings.extend(cert_findings)
    return len(modern_evidence) + 1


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
) -> tuple[
    Future[tuple[list[Evidence], list[Finding]]],
    Future[tuple[list[Evidence], list[Finding]]] | None,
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
    compatibility_future: Future[tuple[list[Evidence], list[Finding]]] | None = None
    if legacy_openssl_path is not None and not scanner.skip_legacy_openssl:
        compatibility_future = _submit_legacy(
            executor,
            scanner,
            target,
            asset,
            legacy_openssl_path,
            timeout_seconds,
            runtime=legacy_runtime or "openssl-legacy",
            legacy_compat=True,
        )
    return modern_future, compatibility_future, cert_future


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
) -> int:
    if target_appears_unreachable(evidence):
        get_logger(__name__).info(
            "scan.legacy_and_cert_probes_skipped", reason="target_appears_unreachable"
        )
        return 0
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="qureddy-tls") as executor:
        modern_future, compatibility_future, cert_future = _submit_optional_futures(
            executor,
            scanner,
            target,
            asset,
            openssl_path,
            modern_runtime,
            legacy_openssl_path,
            legacy_runtime,
            timeout_seconds,
        )
        results = (
            modern_future.result(),
            compatibility_future.result() if compatibility_future else None,
            cert_future.result(),
        )
    return _merge_results(evidence, findings, *results)
