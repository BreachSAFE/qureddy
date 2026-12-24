# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared scan execution and failure-to-exit-code mapping.

The result document and process status have separate consumers, but one source
of truth determines whether a scan reached its endpoint::

    scanner.scan()
        |\
        | +--> exception ------------------> failure result + exit 2/3
        |\
        +----> ScanResult
                  |\
                  +--> summary.failure_category  evidence detail
                  +--> scan.status               completion boundary
                                                    |
                                      completed ---+--> exit 0
                                      failed ------+--> exit 2/3

``failure_category`` is retained for diagnosis even when a partial scan is
complete. It must not independently turn a completed result into a failed
process; that was the #925 contract mismatch.
"""

from __future__ import annotations

from typing import IO, TYPE_CHECKING

import structlog
import typer

from qureddy.cli._errors import (
    EXIT_LOCAL_DEPENDENCY,
    EXIT_OK,
    EXIT_TARGET_FAILED,
    _echo_operator_diagnostic,
)
from qureddy.core.errors import (
    LocalOpenSSLBroken,
    LocalOpenSSLIsLibreSSL,
    LocalOpenSSLLacksGroup,
    LocalOpenSSLMissing,
    LocalOpenSSLTooOld,
    LocalOpenSSLVersionMismatch,
    LocalOpenSSLVersionUnreadable,
    QureddyError,
)
from qureddy.core.logging import get_logger
from qureddy.core.models import (
    LOCAL_CAPABILITY_CATEGORIES,
    FailureCategory,
    OpenSSLDependency,
)
from qureddy.core.status import STATUS_COMPLETED
from qureddy.scanners.tls.scanner import (
    build_capability_failure_result,
    build_scan_failure_result,
)

if TYPE_CHECKING:
    from qureddy.core.contracts import ScanCollector
    from qureddy.core.errors import _LocalOpenSSLProblem
    from qureddy.core.models import ScanResult, ScanTarget


def _handle_local_dependency(
    exc: _LocalOpenSSLProblem,
    scan_target: ScanTarget,
    *,
    machine_format: bool,
) -> ScanResult:
    """Log, surface, and convert a local-OpenSSL failure into a result.

    Consumes the exception's captured `OpenSSLDependency` rather than
    re-probing; re-probing creates a TOCTOU window (issues #30/#274).
    """
    log = get_logger("qureddy.cli")
    log.warning("scan.local_dependency_unusable", error=str(exc))
    # Keep the actionable fix on stderr unless fd-level `2>&1` would
    # corrupt the single machine-readable document (issues #30/#274).
    _echo_operator_diagnostic(str(exc), machine_format=machine_format)
    dependency = exc.dependency or OpenSSLDependency(
        failure_category=FailureCategory.LOCAL_OPENSSL_MISSING,
    )
    return build_capability_failure_result(scan_target, dependency)


def _handle_scan_failure(
    exc: QureddyError,
    scan_target: ScanTarget,
    *,
    machine_format: bool,
) -> ScanResult:
    """Surface a target-scan failure; raise Exit(2) in human mode.

    In machine mode the failure is folded into a result document so the
    single JSON/CBOM payload stays intact; in human mode it exits 2.
    """
    if not machine_format:
        log = get_logger("qureddy.cli")
        log.exception("scan.failed", error=str(exc))
    _echo_operator_diagnostic(f"scan failed: {exc}", machine_format=machine_format)
    if not machine_format:
        raise typer.Exit(code=EXIT_TARGET_FAILED) from None
    return build_scan_failure_result(
        scan_target,
        FailureCategory.TARGET_SCAN_FAILED,
        note=str(exc),
    )


def _legacy_coverage_warning(*, skipped: bool) -> str:
    if skipped:
        return (
            "legacy OpenSSL compatibility-cipher coverage was skipped by request; "
            "RC4/3DES/DES/EXPORT coverage is incomplete"
        )
    return (
        "OpenSSL 1.0.2u compatibility-cipher coverage was unavailable; "
        "RC4/3DES/DES/EXPORT coverage is incomplete. Provision the managed "
        "legacy runtime or set QUREDDY_LEGACY_OPENSSL"
    )


def _warn_if_legacy_coverage_is_missing(
    result: ScanResult, scanner: ScanCollector, *, machine_format: bool
) -> None:
    """Make incomplete legacy-cipher coverage visible without failing the scan."""
    if machine_format:
        return
    dependency = next(
        (item for item in result.dependencies if item.name == "openssl-legacy"),
        None,
    )
    if (
        dependency is None
        or dependency.failure_category is not FailureCategory.LOCAL_OPENSSL_MISSING
    ):
        return
    _echo_operator_diagnostic(
        _legacy_coverage_warning(skipped=getattr(scanner, "skip_legacy_openssl", False)),
        machine_format=machine_format,
    )


def _result_exit_code(result: ScanResult) -> int:
    if result.summary.failure_category in LOCAL_CAPABILITY_CATEGORIES:
        return EXIT_LOCAL_DEPENDENCY
    if result.summary.failure_category is not None and result.scan.status != STATUS_COMPLETED:
        return EXIT_TARGET_FAILED
    return EXIT_OK


def _execute_scan(
    scanner: ScanCollector,
    scan_target: ScanTarget,
    timeout: int,
    *,
    machine_format: bool,
) -> tuple[ScanResult, int]:
    """Run the scan; map local-capability + scan failures to exit codes.

    Returns `(result, exit_code)`. Exit codes: 0 ok, 2 target failed,
    3 local dependency, 4 usage (handled upstream).
    """
    try:
        result = scanner.scan(scan_target, timeout_seconds=timeout)
        exit_code = EXIT_OK
    except (
        LocalOpenSSLBroken,
        LocalOpenSSLMissing,
        LocalOpenSSLTooOld,
        LocalOpenSSLVersionMismatch,
        LocalOpenSSLVersionUnreadable,
        LocalOpenSSLIsLibreSSL,
        LocalOpenSSLLacksGroup,
    ) as exc:
        result = _handle_local_dependency(exc, scan_target, machine_format=machine_format)
        exit_code = EXIT_LOCAL_DEPENDENCY
    except QureddyError as exc:
        result = _handle_scan_failure(exc, scan_target, machine_format=machine_format)
        exit_code = EXIT_TARGET_FAILED

    if exit_code == EXIT_OK:
        _warn_if_legacy_coverage_is_missing(result, scanner, machine_format=machine_format)

    if exit_code == EXIT_OK:
        exit_code = _result_exit_code(result)
    return result, exit_code


def cleanup_run_context(log_stream: IO[str] | None = None) -> None:
    """Clear per-run context variables and close the optional log stream.

    Call this in a finally block after a scan run completes or fails.
    """
    structlog.contextvars.clear_contextvars()
    if log_stream is not None:
        log_stream.close()
