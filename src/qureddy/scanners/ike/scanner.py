# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Mode results -> per-exchange evidence -> aggregate status and canonical ScanResult."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.contracts import (
    Capability,
    CollectionFailure,
    CollectionFailureKind,
    CollectionResult,
    ScanSource,
    SourceKind,
)
from qureddy.core.errors import _LocalOpenSSLProblem
from qureddy.core.ids import canonicalize_scan_result, scan_id
from qureddy.core.ike import REJECTION, recorded_notification
from qureddy.core.models import (
    Evidence,
    ExternalToolDependency,
    FailureCategory,
    ObservationType,
    ScanResult,
    ScanTarget,
)
from qureddy.core.targets import parse_ike_target
from qureddy.scanners.common.assets import build_endpoint_asset
from qureddy.scanners.common.failures import build_failure_result
from qureddy.scanners.common.metadata import build_scan_metadata
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.common.process import shutdown_requested
from qureddy.scanners.ike.active import local_session_evidence
from qureddy.scanners.ike.adapter import IkeScanAdapter
from qureddy.scanners.ike.classify import classify_ike, responding_modes
from qureddy.scanners.ike.evidence import session_evidence
from qureddy.scanners.ike.native_adapter import NativeIkeAdapter, configured_native
from qureddy.scanners.ike.native_pass import native_dependencies, run_native_pass
from qureddy.scanners.ike.types import IKEMode
from qureddy.scanners.tls.openssl_probe._constants import (
    ENV_OVERRIDE,
    OPENSSL_LTS_LABEL,
    PINNED_OPENSSL_VERSION,
)

if TYPE_CHECKING:
    from qureddy.scanners.ike.strongswan import Session

_MODES = (IKEMode.IKEV1_MAIN, IKEMode.IKEV1_AGGRESSIVE, IKEMode.IKEV2)
_NAT_T_PORT = 4500


class IKEScanner:
    """Collect live probes and matching client state, or replay logs offline."""

    scanner_name = "ike"
    collector_name = "ike-scan"
    collector_version = "1"
    capabilities = frozenset({Capability.IKE_ENDPOINT})

    def __init__(
        self,
        adapter: IkeScanAdapter | None = None,
        *,
        nat_t: bool = False,
        sessions: tuple[Session, ...] = (),
        local_sessions: bool = True,
        native: NativeIkeAdapter | None = None,
    ) -> None:
        """Configure the tool adapter, the optional NAT-T pass and the native IKEv2 pass.

        ``native`` is supplied by the caller that composes a live scan. A
        scanner built without it issues only what its adapter issues, so a test
        injecting an adapter double never sends a datagram it did not ask for.
        """
        self._adapter = adapter or IkeScanAdapter()
        self._native = native
        self._nat_t = nat_t
        self._sessions = sessions
        self._local_sessions = local_sessions

    def collect(self, source: ScanSource, *, timeout_seconds: int) -> CollectionResult:
        """Collect a complete endpoint result through the canonical collector seam."""
        if source.kind is not SourceKind.ENDPOINT or source.protocol != "ike":
            return CollectionResult(
                collector=self.collector_name,
                collector_version=self.collector_version,
                failure=CollectionFailure(
                    kind=CollectionFailureKind.UNSUPPORTED,
                    message=f"collector does not support {source.kind.value}/{source.protocol!r}",
                ),
            )
        result = self.scan(parse_ike_target(source.locator), timeout_seconds=timeout_seconds)
        return CollectionResult(
            collector=self.collector_name,
            collector_version=self.collector_version,
            scan_result=result,
        )

    def scan(self, subject: ScanTarget, *, timeout_seconds: int) -> ScanResult:
        """Scan one IKE endpoint and assemble the shared result contract."""
        started = datetime.now(UTC)
        asset = build_endpoint_asset(subject, asset_type="ike.endpoint", protocol="ike")
        if self._sessions:
            evidence = self._recorded(subject, asset.id)
            attempts = len(self._sessions)
            failure = None
            dependencies: tuple[ExternalToolDependency, ...] = ()
        else:
            try:
                runtime = native_dependencies(self._native)
            except _LocalOpenSSLProblem as exc:
                return _runtime_failure(subject, exc, started)
            evidence, categories, attempts = self._collect(
                subject, asset_id=asset.id, timeout_seconds=timeout_seconds
            )
            plan = (subject, asset.id, evidence, timeout_seconds, self._nat_t)
            attempts += run_native_pass(self._native, *plan)
            dependency = self._adapter.dependency()
            failure = _summary_failure(evidence, categories, dependency=dependency)
            dependencies = (dependency, *runtime)
        # A tunnel on this client cannot change the outcome of this run's proposals.
        status = _scan_status(evidence, failure)
        installed = self._installed(subject, asset.id, timeout_seconds)
        if installed:
            evidence.extend(installed)
            dependencies += (ExternalToolDependency(name="swanctl"),)
        scan = build_scan_metadata(
            scan_id=scan_id(subject, scanner_name=self.scanner_name),
            started_at=started,
            scanner_name=self.scanner_name,
            status=status,
            total_attempts=attempts,
        )
        findings = classify_ike(asset, evidence, as_of=scan.completed_at.date())
        return canonicalize_scan_result(
            ScanResult(
                scan=scan,
                target=subject,
                dependencies=dependencies,
                assets=(asset,),
                evidence=tuple(evidence),
                findings=tuple(findings),
                summary=build_scan_summary(subject, findings, evidence, failure, protocol="ike"),
            )
        )

    def _recorded(self, target: ScanTarget, asset_id: str) -> list[Evidence]:
        """Keep transcript replay independent of the local OpenSSL configuration."""
        if any(item.endpoint != target.locator for item in self._sessions):
            raise ValueError("Recorded session endpoint differs from scan target")
        return [
            row
            for n, session in enumerate(self._sessions, 1)
            for row in session_evidence(session, asset_id, n)
        ]

    def _installed(self, target: ScanTarget, asset_id: str, timeout: int) -> list[Evidence]:
        """A transcript replay must never consult the local daemon."""
        if self._sessions or not self._local_sessions or shutdown_requested():
            return []
        return local_session_evidence(target, asset_id, timeout)

    def _collect(
        self, target: ScanTarget, *, asset_id: str, timeout_seconds: int
    ) -> tuple[list[Evidence], list[FailureCategory], int]:
        """Collect the bounded probe plan and preserve each typed failure."""
        evidence: list[Evidence] = []
        categories: list[FailureCategory] = []
        plan = _probe_plan(target, nat_t=self._nat_t)
        responding_modes: set[IKEMode] = set()
        attempts = 0
        for mode, port, nat_t in plan:
            if shutdown_requested():
                break
            if not nat_t and mode in responding_modes:
                continue
            source = _scan_source(target, asset_id=asset_id, mode=mode, port=port, nat_t=nat_t)
            collected = self._adapter.run(source, timeout_seconds=timeout_seconds)
            attempts += 1
            evidence.extend(collected.evidence)
            if any(
                record.observation_type is ObservationType.OBSERVED for record in collected.evidence
            ):
                responding_modes.add(mode)
            categories.extend(
                record.failure_category
                for record in collected.evidence
                if record.failure_category is not None
            )
            collection_category = _collection_failure_category(collected.failure)
            if collection_category is not None:
                categories.append(collection_category)
        return evidence, categories, attempts


def _runtime_failure(
    target: ScanTarget, exc: _LocalOpenSSLProblem, started: datetime
) -> ScanResult:
    """Report a local configuration error before any endpoint collection."""
    dependency = exc.dependency
    category = dependency.failure_category if dependency else None
    reason = (
        "LibreSSL is unsupported. " if category is FailureCategory.LOCAL_OPENSSL_IS_LIBRESSL else ""
    )
    return build_failure_result(
        target,
        category or FailureCategory.LOCAL_OPENSSL_MISSING,
        protocol="ike",
        evidence_type="ike.capability",
        source="qureddy.openssl",
        note=(
            f"{reason}Set {ENV_OVERRIDE} to the absolute path of a supported OpenSSL "
            f"{OPENSSL_LTS_LABEL}.x executable (minimum {PINNED_OPENSSL_VERSION})."
        ),
        scanner_name=IKEScanner.scanner_name,
        started_at=started,
    )


def _probe_plan(target: ScanTarget, *, nat_t: bool) -> tuple[tuple[IKEMode, int, bool], ...]:
    """Return the ordered direct or NAT-T-first probe plan."""
    standard = tuple((mode, target.port, False) for mode in _MODES)
    if not nat_t:
        return standard
    natt = tuple((mode, _NAT_T_PORT, True) for mode in _MODES)
    if target.port == _NAT_T_PORT:
        return natt
    return tuple(
        probe
        for mode in _MODES
        for probe in ((mode, _NAT_T_PORT, True), (mode, target.port, False))
    )


def _scan_source(
    target: ScanTarget, *, asset_id: str, mode: IKEMode, port: int, nat_t: bool
) -> ScanSource:
    """Build one registry-compatible source for an IKE mode and transport."""
    rendered = f"[{target.host}]" if ":" in target.host else target.host
    return ScanSource(
        kind=SourceKind.ENDPOINT,
        locator=f"ike://{rendered}:{port}",
        protocol="ike",
        metadata={"asset_id": asset_id, "mode": mode.value, "nat_t": str(nat_t).lower()},
    )


def _summary_failure(
    evidence: list[Evidence],
    categories: list[FailureCategory],
    *,
    dependency: ExternalToolDependency,
) -> FailureCategory | None:
    """Select the summary failure unless positive evidence supersedes it."""
    # Checked first: with ike-scan absent the native pass can still observe the
    # responder, and an observation outranks a missing tool.
    if any(record.observation_type is ObservationType.OBSERVED for record in evidence):
        return None
    if dependency.failure_category is not None:
        return dependency.failure_category
    meaningful = [
        category
        for category in categories
        if category is not FailureCategory.IKE_TARGET_NO_RESPONSE
    ]
    return meaningful[0] if meaningful else None


def _collection_failure_category(failure: CollectionFailure | None) -> FailureCategory | None:
    """Map adapter failures onto the stable public failure vocabulary."""
    if failure is None:
        return None
    return {
        CollectionFailureKind.TIMEOUT: FailureCategory.IKE_PROBE_TIMEOUT,
        CollectionFailureKind.MALFORMED: FailureCategory.IKE_OUTPUT_MALFORMED,
        CollectionFailureKind.UNAVAILABLE: FailureCategory.LOCAL_IKE_SCAN_MISSING,
        CollectionFailureKind.EXECUTION: FailureCategory.LOCAL_IKE_SCAN_BROKEN,
    }.get(failure.kind, FailureCategory.IKE_OUTPUT_MALFORMED)


def _scan_status(evidence: list[Evidence], failure: FailureCategory | None) -> str:
    """Derive canonical scan status from failures and responder evidence."""
    if failure is not None:
        return failure.value
    if responding_modes(evidence):
        return "completed"
    rules = {rule for row in evidence if (rule := recorded_notification(row))}
    if rules:
        return "rejected" if rules == {REJECTION} else "notified"
    return "no_response"


def scan_ike(
    target: ScanTarget,
    *,
    timeout_seconds: int = 8,
    nat_t: bool = False,
    binary_name: str = "ike-scan",
    source_port: int = 0,
    local_sessions: bool = True,
) -> ScanResult:
    """Convenience entry point for one IKE endpoint scan."""
    adapter = IkeScanAdapter(binary_name, source_port=source_port)
    return IKEScanner(
        adapter, nat_t=nat_t, local_sessions=local_sessions, native=configured_native()
    ).scan(target, timeout_seconds=timeout_seconds)
