# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""TLS scanner orchestrator.

    Probe rows + findings → canonical inventory → TLS summary → scan context

Evidence construction lives in `_evidence.py`. The summary in `_summary.py`
selects its sources only after the completed scan has stable evidence IDs.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import structlog

from qureddy.core.contracts import Scanner
from qureddy.core.errors import LocalOpenSSLMissing
from qureddy.core.ids import apply_scan_context, canonicalize_inventory, scan_id
from qureddy.core.logging import get_logger
from qureddy.core.models import (
    Asset,
    Evidence,
    FailureCategory,
    Finding,
    OpenSSLDependency,
    ProbeResult,
    ScanResult,
    ScanTarget,
)
from qureddy.core.policy import classify_evidence
from qureddy.core.retry import run_with_retries
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.tls._collection import (
    collect_classical_evidence,
    collect_group_evidence,
    collect_legacy_lane,
)
from qureddy.scanners.tls._evidence import build_asset
from qureddy.scanners.tls._optional_axes import collect_optional_axes
from qureddy.scanners.tls._peer_check import checked_leaf
from qureddy.scanners.tls._presented_chain import parse_presented_certificates, presented_chain
from qureddy.scanners.tls._scan_failures import (
    build_capability_failure_result,
    build_scan_failure_result,
)
from qureddy.scanners.tls._summary import (
    build_summary,
    scan_readiness,
    scan_status,
    summary_failure_category,
)
from qureddy.scanners.tls.cert_probe import fetch_certificate_pem
from qureddy.scanners.tls.openssl_probe import DEFAULT_TIMEOUT_SECONDS
from qureddy.scanners.tls.openssl_probe.capability import resolve_openssl_with_capability
from qureddy.scanners.tls.openssl_probe.resolver import resolve_legacy_openssl

if TYPE_CHECKING:
    from qureddy.core.coverage import CoverageReceipt
    from qureddy.scanners.tls.connection import StartTLSMode

_build_summary = build_summary
_scan_readiness = scan_readiness
_summary_failure_category = summary_failure_category


def _runtime_label(dependency: OpenSSLDependency) -> str:
    """Return a stable lane name with the resolved runtime version when known."""
    return f"{dependency.name}/{dependency.version}" if dependency.version else dependency.name


@dataclass(frozen=True, slots=True)
class RetryConfig:
    """Retry knobs passed in by the CLI."""

    retries: int = 0
    retry_delay: float = 1.0
    retry_on: frozenset[FailureCategory] = frozenset()


def _completed_scan_result(
    target: ScanTarget,
    asset: Asset,
    dependency: OpenSSLDependency,
    legacy_dependency: OpenSSLDependency | None,
    evidence: list[Evidence],
    findings: list[Finding],
    scan_id: str,
    started: datetime,
    total_attempts: int,
    coverage: tuple[CoverageReceipt, ...] = (),
) -> ScanResult:
    completed = datetime.now(UTC)
    # Tied score factors use the evidence ID to choose which observation to cite.
    assets, evidence, findings, _ = canonicalize_inventory(target, (asset,), evidence, findings)
    summary = build_summary(target, findings, evidence)
    scan = build_scan_metadata(
        scan_id=scan_id,
        started_at=started,
        scanner_name="tls",
        status=scan_status(summary.failure_category, evidence),
        total_attempts=total_attempts,
        completed_at=completed,
    )
    get_logger(__name__).info(
        "scan.complete",
        duration_ms=scan.duration_ms,
        finding_count=len(findings),
        readiness=summary.readiness.value,
    )
    return apply_scan_context(
        ScanResult(
            scan=scan,
            target=target,
            dependencies=(dependency,)
            if legacy_dependency is None
            else (dependency, legacy_dependency),
            coverage=coverage,
            assets=assets,
            evidence=tuple(evidence),
            findings=tuple(findings),
            summary=summary,
        )
    )


def _run_tls_scan(
    scanner: TLSScanner,
    target: ScanTarget,
    timeout_seconds: int,
) -> ScanResult:
    started = datetime.now(UTC)
    scan_id = _begin_scan(target)
    openssl_path, dependency = scanner._check_capability(timeout_seconds)  # noqa: SLF001
    legacy_openssl_path, legacy_dependency = scanner._check_legacy_capability(  # noqa: SLF001
        timeout_seconds
    )
    asset = build_asset(target)
    evidence, total_attempts = scanner._collect_evidence(  # noqa: SLF001
        target=target,
        asset=asset,
        openssl_path=openssl_path,
        runtime=_runtime_label(dependency),
        timeout_seconds=timeout_seconds,
    )
    findings = classify_evidence(asset, evidence)
    optional_attempts, coverage = collect_optional_axes(
        scanner,
        target,
        asset,
        openssl_path,
        _runtime_label(dependency),
        legacy_openssl_path,
        _runtime_label(legacy_dependency) if legacy_openssl_path else None,
        timeout_seconds,
        evidence,
        findings,
    )
    total_attempts += optional_attempts
    return _completed_scan_result(
        target,
        asset,
        dependency,
        # An explicit skip records coverage without checking for a local runtime.
        None if scanner.skip_legacy_openssl else legacy_dependency,
        evidence,
        findings,
        scan_id,
        started,
        total_attempts,
        coverage,
    )


def _begin_scan(target: ScanTarget) -> str:
    run_id = scan_id(target, scanner_name="tls")
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(scan_id=run_id, target=target.locator)
    get_logger(__name__).info("scan.start", host=target.host, port=target.port)
    return run_id


class TLSScanner(Scanner[ScanTarget]):
    """Orchestrate one TLS scan from capability check through classification."""

    scanner_name = "tls"

    def __init__(
        self,
        *,
        openssl_path: str | None = None,
        legacy_openssl_path: str | None = None,
        retry: RetryConfig | None = None,
        starttls: StartTLSMode | None = None,
        skip_legacy_openssl: bool = False,
    ) -> None:
        """Initialize the scanner with optional OpenSSL path + retry config.

        `openssl_path` is the override the CLI passes via `--openssl`; when
        None the probe module resolves via `QUREDDY_OPENSSL` env var then
        PATH. `retry` defaults to no retries; CLI passes its parsed
        `RetryConfig` for `--retry-on / --retries / --retry-delay`.
        """
        self._openssl_path_override = openssl_path
        self._legacy_openssl_path = legacy_openssl_path
        self._retry = retry or RetryConfig()
        self._starttls = starttls
        self._skip_legacy_openssl = skip_legacy_openssl

    @property
    def starttls(self) -> StartTLSMode | None:
        """Return the configured application-protocol upgrade mode."""
        return self._starttls

    @property
    def skip_legacy_openssl(self) -> bool:
        """Return whether the explicit legacy compatibility lane is disabled."""
        return self._skip_legacy_openssl

    def scan(
        self,
        target: ScanTarget,
        *,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    ) -> ScanResult:
        """Run a full TLS scan against the target."""
        # Programmatic callers can configure an upgrade solely on the scanner.
        # Bind it before deriving IDs so all evidence describes the actual connection.
        if target.starttls_mode is not None and target.starttls_mode != self.starttls:
            raise ValueError("target and scanner STARTTLS modes disagree")
        target = target.model_copy(update={"starttls_mode": self.starttls})
        return _run_tls_scan(self, target, timeout_seconds)

    def _check_capability(self, timeout_seconds: int) -> tuple[str, OpenSSLDependency]:
        return resolve_openssl_with_capability(
            self._openssl_path_override, timeout_seconds=timeout_seconds
        )

    def _check_legacy_capability(
        self, timeout_seconds: int
    ) -> tuple[str | None, OpenSSLDependency]:
        if self._skip_legacy_openssl:
            return None, OpenSSLDependency(
                name="openssl-legacy",
                failure_category=FailureCategory.LOCAL_OPENSSL_MISSING,
            )
        if self._legacy_openssl_path is None:
            path, dependency = resolve_legacy_openssl(timeout_seconds=timeout_seconds)
        else:
            path, dependency = resolve_legacy_openssl(
                self._legacy_openssl_path, timeout_seconds=timeout_seconds
            )
            if path is None:
                raise LocalOpenSSLMissing(
                    "--legacy requires the absolute path of an executable OpenSSL 1.0.2u helper.",
                    dependency=dependency,
                )
        get_logger(__name__).info("legacy_openssl.resolved", path=path, version=dependency.version)
        return path, dependency

    def _collect_evidence(
        self,
        *,
        target: ScanTarget,
        asset: Asset,
        openssl_path: str,
        runtime: str,
        timeout_seconds: int,
    ) -> tuple[list[Evidence], int]:
        group_evidence, group_attempts = collect_group_evidence(
            self,
            target=target,
            asset=asset,
            openssl_path=openssl_path,
            runtime=runtime,
            timeout_seconds=timeout_seconds,
        )
        classical_evidence, classical_attempts = collect_classical_evidence(
            self,
            target=target,
            asset=asset,
            openssl_path=openssl_path,
            runtime=runtime,
            timeout_seconds=timeout_seconds,
        )
        return group_evidence + classical_evidence, group_attempts + classical_attempts

    _collect_legacy_evidence = staticmethod(collect_legacy_lane)

    @staticmethod
    def _collect_cert_evidence(
        *,
        target: ScanTarget,
        asset: Asset,
        openssl_path: str,
        timeout_seconds: int,
        runtime: str = "openssl",
        starttls: StartTLSMode | None = None,
        group: str | None = None,
        now: datetime | None = None,
    ) -> tuple[list[Evidence], tuple[Finding, ...]]:
        """Collect certificate evidence without making it a scan prerequisite."""
        log = get_logger(__name__)
        log.info("probe.phase.start", phase="certificate")
        started = time.monotonic()
        try:
            pem = fetch_certificate_pem(
                openssl_path,
                target.host,
                target.port,
                target.sni,
                timeout_seconds=timeout_seconds,
                starttls=starttls,
                group=group,
            )
        except (LocalOpenSSLMissing, ValueError):  # fmt: skip
            pem = ""
        records = parse_presented_certificates(openssl_path, pem, timeout_seconds)
        evidence, findings = presented_chain(asset, records, runtime=runtime, now=now)
        evidence[0] = checked_leaf(evidence, target, openssl_path, timeout_seconds, now)
        duration_ms = int((time.monotonic() - started) * 1000)
        # One fetch can produce a chain or a single unavailable observation.
        # Attach its cost once, on the first record in wire order.
        evidence[0] = evidence[0].model_copy(update={"duration_ms": duration_ms})
        log.info(
            "probe.phase.complete", phase="certificate", count=len(records), duration_ms=duration_ms
        )
        return evidence, findings

    def _probe_with_retries(
        self,
        probe_fn: Callable[..., ProbeResult],
        *,
        target: ScanTarget,
        openssl_path: str,
        timeout_seconds: int,
        group: str | None = None,
        cipher_suite: str | None = None,
        starttls: StartTLSMode | None = None,
    ) -> list[ProbeResult]:
        extra = {
            key: value
            for key, value in (("group", group), ("cipher_suite", cipher_suite))
            if value is not None
        }
        return run_with_retries(
            lambda n: probe_fn(
                openssl_path,
                target.host,
                target.port,
                target.sni,
                timeout_seconds=timeout_seconds,
                attempt_number=n,
                **extra,
                starttls=starttls,
            ),
            retries=self._retry.retries,
            retry_delay=self._retry.retry_delay,
            retry_on=self._retry.retry_on,
        )


__all__ = [
    "RetryConfig",
    "TLSScanner",
    "build_capability_failure_result",
    "build_scan_failure_result",
]
