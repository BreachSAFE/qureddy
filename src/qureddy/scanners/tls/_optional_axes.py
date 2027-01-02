# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Concurrent collection of TLS supplemental evidence."""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from qureddy.core.coverage import CoverageReceipt
from qureddy.core.logging import get_logger
from qureddy.core.policy import classify_evidence, is_tls13_negotiation
from qureddy.core.vocabulary import CoverageState, StartTLSMode
from qureddy.scanners.tls._collection import collect_cipher_suite_evidence
from qureddy.scanners.tls._legacy_findings import starttls_gap_evidence
from qureddy.scanners.tls._scan_failures import target_appears_unreachable
from qureddy.scanners.tls.connection import requires_xmpp_host
from qureddy.scanners.tls.legacy_probe import (
    INDIVIDUAL_SWEEP_BUDGET_SECONDS,
    MAX_INDIVIDUAL_PROBE_WORKERS,
)

_LEGACY_RESULT_FIELDS = 2

if TYPE_CHECKING:
    from qureddy.core.models import Asset, Evidence, Finding, ScanTarget
    from qureddy.scanners.tls.scanner import TLSScanner


@dataclass(frozen=True, slots=True)
class _OptionalAxisContext:
    scanner: TLSScanner
    target: ScanTarget
    asset: Asset
    openssl_path: str
    modern_runtime: str
    legacy_openssl_path: str | None
    legacy_runtime: str | None
    timeout_seconds: int
    probe_executor: ThreadPoolExecutor
    probe_deadline: float
    confirmed_group: str | None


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


def _submit_modern(
    executor: ThreadPoolExecutor,
    context: _OptionalAxisContext,
) -> Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]]:
    return _submit_legacy(
        executor,
        context.scanner,
        context.target,
        context.asset,
        context.openssl_path,
        context.timeout_seconds,
        runtime=context.modern_runtime,
        native_fallback=context.legacy_openssl_path is None,
        probe_executor=context.probe_executor,
        probe_deadline=context.probe_deadline,
    )


def _submit_cert(
    executor: ThreadPoolExecutor,
    context: _OptionalAxisContext,
) -> Future[tuple[list[Evidence], tuple[Finding, ...]]]:
    return executor.submit(
        context.scanner._collect_cert_evidence,  # noqa: SLF001
        target=context.target,
        asset=context.asset,
        openssl_path=context.openssl_path,
        timeout_seconds=context.timeout_seconds,
        runtime=context.modern_runtime,
        starttls=context.scanner.starttls,
        group=context.confirmed_group,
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
    cert_result: tuple[list[Evidence], tuple[Finding, ...]],
    cipher_suite_result: tuple[list[Evidence], CoverageReceipt] | None = None,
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
    # Count one certificate fetch and one attempt per versioned sweep.
    # Timeouts retain their version. A coverage gap has none, wherever it was merged.
    attempts = 1 + sum(
        row.evidence_type == "tls.legacy.protocol" and row.protocol_version is not None
        for row in evidence
    )
    if compatibility_coverage is not None:
        coverage.append(compatibility_coverage)
    cert_evidence, cert_findings = cert_result
    evidence.extend(cert_evidence)
    findings.extend(cert_findings)
    if cipher_suite_result is not None:
        cipher_evidence, cipher_coverage = cipher_suite_result
        evidence.extend(cipher_evidence)
        coverage.append(cipher_coverage)
        attempts += len(cipher_evidence)
    return attempts, tuple(coverage)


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
    context: _OptionalAxisContext,
) -> tuple[
    Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]],
    Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]] | None,
    Future[tuple[list[Evidence], tuple[Finding, ...]]],
    Future[tuple[list[Evidence], CoverageReceipt]],
]:
    modern_future = _submit_modern(executor, context)
    cert_future = _submit_cert(executor, context)
    cipher_suite_future = _submit_cipher_suite(executor, context)
    compatibility_future = _submit_compatibility(
        executor,
        context,
    )
    return modern_future, compatibility_future, cert_future, cipher_suite_future


def _submit_cipher_suite(
    executor: ThreadPoolExecutor,
    context: _OptionalAxisContext,
) -> Future[tuple[list[Evidence], CoverageReceipt]]:
    return executor.submit(
        collect_cipher_suite_evidence,
        context.scanner,
        target=context.target,
        asset=context.asset,
        openssl_path=context.openssl_path,
        runtime=context.modern_runtime,
        group=context.confirmed_group,
        timeout_seconds=context.timeout_seconds,
        probe_executor=context.probe_executor,
        probe_deadline=context.probe_deadline,
    )


def _submit_compatibility(
    executor: ThreadPoolExecutor,
    context: _OptionalAxisContext,
) -> Future[tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]]] | None:
    if context.legacy_openssl_path is None:
        return None
    return _submit_legacy(
        executor,
        context.scanner,
        context.target,
        context.asset,
        context.legacy_openssl_path,
        context.timeout_seconds,
        runtime=context.legacy_runtime or "openssl-legacy",
        legacy_compat=True,
        probe_executor=context.probe_executor,
        probe_deadline=context.probe_deadline,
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
    confirmed_group: str | None,
) -> tuple[
    tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]],
    tuple[list[Evidence], list[Finding], tuple[CoverageReceipt, ...]] | None,
    tuple[list[Evidence], tuple[Finding, ...]],
    tuple[list[Evidence], CoverageReceipt],
]:
    deadline = time.monotonic() + INDIVIDUAL_SWEEP_BUDGET_SECONDS
    with (
        ThreadPoolExecutor(
            max_workers=MAX_INDIVIDUAL_PROBE_WORKERS,
            thread_name_prefix="qureddy-tls-cipher",
        ) as probe_executor,
        ThreadPoolExecutor(max_workers=4, thread_name_prefix="qureddy-tls") as executor,
    ):
        context = _OptionalAxisContext(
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
            confirmed_group,
        )
        modern, compatibility, cert, cipher_suite = _submit_optional_futures(executor, context)
        return (
            modern.result(),
            compatibility.result() if compatibility else None,
            cert.result(),
            cipher_suite.result(),
        )


def _new_group_negotiations(primary: list[Evidence], suites: list[Evidence]) -> list[Evidence]:
    """Keep one successful suite observation for each group missed by primary probes."""
    seen = {item.negotiated_group for item in primary if is_tls13_negotiation(item)}
    additional = []
    for item in suites:
        group = item.negotiated_group
        if group and group not in seen and is_tls13_negotiation(item):
            seen.add(group)
            additional.append(item)
    return additional


def _confirmed_group(evidence: list[Evidence], asset: Asset, runtime: str) -> str | None:
    """Reuse a scanner-selected group only after a matching TLS 1.3 handshake."""
    for item in evidence:
        if (
            item.asset_id == asset.id
            and item.runtime == runtime
            and is_tls13_negotiation(item)
            and item.expected_group
            and item.negotiated_group == item.expected_group
        ):
            return item.expected_group
    return None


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
        return 0, _native_coverage_gap(scanner.starttls) + _not_run_coverage(
            modern_runtime,
            legacy_runtime or "openssl-legacy",
            "target_unreachable",
        )
    compatibility_coverage = _legacy_coverage_gap(scanner, legacy_runtime, target.sni)
    modern_result, compatibility_result, cert_result, cipher_suite_result = _run_optional_futures(
        scanner,
        target,
        asset,
        openssl_path,
        modern_runtime,
        None if compatibility_coverage else legacy_openssl_path,
        legacy_runtime,
        timeout_seconds,
        _confirmed_group(evidence, asset, modern_runtime),
    )
    findings.extend(
        classify_evidence(asset, _new_group_negotiations(evidence, cipher_suite_result[0]))
    )
    attempts, receipts = _merge_results(
        evidence,
        findings,
        modern_result,
        compatibility_result,
        compatibility_coverage,
        cert_result,
        cipher_suite_result,
    )
    # Direct TLS can still use the native selector. STARTTLS cannot, so a
    # missing or skipped helper leaves the same gap as an unsupported mode.
    if compatibility_coverage is not None and scanner.starttls is not None:
        evidence.append(starttls_gap_evidence(asset, compatibility_coverage))
    return attempts, receipts + _native_coverage_gap(scanner.starttls)


def _native_coverage_gap(mode: StartTLSMode | None) -> tuple[CoverageReceipt, ...]:
    """OpenSSL owns STARTTLS and cannot lend its upgraded socket to the selector."""
    if mode is None:
        return ()
    return (
        CoverageReceipt(
            collector="tls.native_excluded_suites",
            runtime="native",
            scope=f"starttls:{mode.value}",
            state=CoverageState.NOT_RUN,
            reason="native_selector_requires_direct_tls",
        ),
    )


def _legacy_coverage_gap(
    scanner: TLSScanner, legacy_runtime: str | None, sni: str | None
) -> CoverageReceipt | None:
    """Keep local OpenSSL 1.0.2 argument rejection out of peer observations (#941)."""
    mode = scanner.starttls
    scope = "runtime"
    if scanner.skip_legacy_openssl:
        reason = "skipped_by_request"
    elif legacy_runtime is None:
        reason = "runtime_unavailable"
    elif mode is None or mode in (
        StartTLSMode.SMTP,
        StartTLSMode.POP3,
        StartTLSMode.IMAP,
        StartTLSMode.FTP,
    ):
        return None
    elif mode is StartTLSMode.XMPP:
        # OpenSSL 1.0.2 supports the XMPP upgrade but lacks -xmpphost.
        if not requires_xmpp_host(mode, sni):
            return None
        scope = f"starttls:{mode.value}"
        reason = "xmpphost_unsupported_by_runtime"
    else:
        scope = f"starttls:{mode.value}"
        reason = "starttls_unsupported_by_runtime"
    return CoverageReceipt(
        collector="tls.legacy_cipher_sweep",
        runtime=legacy_runtime or "openssl-legacy",
        scope=scope,
        state=CoverageState.NOT_RUN,
        reason=reason,
    )


def _not_run_coverage(
    modern_runtime: str, compatibility_runtime: str, reason: str
) -> tuple[CoverageReceipt, ...]:
    """Represent optional lanes that were not reached as explicit coverage."""
    return (
        CoverageReceipt(
            collector="tls.tls13_ciphersuite_sweep",
            runtime=modern_runtime,
            scope="TLSv1.3",
            state=CoverageState.NOT_RUN,
            reason=reason,
        ),
        *tuple(
            CoverageReceipt(
                collector="tls.legacy_cipher_sweep",
                runtime=runtime,
                scope="runtime",
                state=CoverageState.NOT_RUN,
                reason=reason,
            )
            for runtime in (modern_runtime, compatibility_runtime)
        ),
    )
