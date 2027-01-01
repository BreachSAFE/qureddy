# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Run the native IKEv2 sweep beside the ike-scan probe plan inside one scan.

ike-scan offers one fixed IKEv2 proposal, so a responder that accepts a
different group stays silent to it. The native sweep offers each group and
follows the group a refusal names. Both run on every live scan: the ike-scan
rows keep IKEv1 coverage and the native rows carry the IKEv2 selection.
"""

from __future__ import annotations

from qureddy.core.contracts import ScanSource, SourceKind
from qureddy.core.models import Evidence, ExternalToolDependency, ObservationType, ScanTarget
from qureddy.scanners.common.process import shutdown_requested
from qureddy.scanners.ike._packet import PORT_NAT_T
from qureddy.scanners.ike.native_adapter import FIRST_ATTEMPT_KEY, NativeIkeAdapter
from qureddy.scanners.ike.types import IKEMode

__all__ = ["native_dependencies", "run_native_pass"]


def _plan(target: ScanTarget, *, nat_t: bool) -> tuple[tuple[int, bool], ...]:
    """Return the ports to try, NAT-T first when it was requested."""
    direct = (target.port, target.port == PORT_NAT_T)
    if not nat_t or target.port == PORT_NAT_T:
        return (direct,)
    return ((PORT_NAT_T, True), direct)


def _is_ikev2_on(row: Evidence, transport: str) -> bool:
    """True for a numbered IKEv2 probe row on one transport."""
    mode, used = row.ike_exchange_mode, row.transport
    if row.attempt_number is None or mode is None or used is None:
        return False
    return mode.value == IKEMode.IKEV2.value and used.value == transport


def _next_attempt(evidence: list[Evidence], *, nat_t: bool) -> int:
    """Return the first unused attempt number for IKEv2 on one transport.

    A report keys a probe row by mode, transport and attempt number. Starting
    the native rows after the ike-scan rows keeps every key distinct.
    """
    transport = "nat_t" if nat_t else "udp"
    used = [row.attempt_number or 0 for row in evidence if _is_ikev2_on(row, transport)]
    return max(used, default=0) + 1


def _source(target: ScanTarget, asset_id: str, port: int, *, nat_t: bool, first: int) -> ScanSource:
    rendered = f"[{target.host}]" if ":" in target.host else target.host
    return ScanSource(
        kind=SourceKind.ENDPOINT,
        locator=f"ike://{rendered}:{port}",
        protocol="ike",
        metadata={
            "asset_id": asset_id,
            "mode": IKEMode.IKEV2.value,
            "nat_t": str(nat_t).lower(),
            FIRST_ATTEMPT_KEY: str(first),
        },
    )


def run_native_pass(
    native: NativeIkeAdapter | None,
    target: ScanTarget,
    asset_id: str,
    evidence: list[Evidence],
    timeout_seconds: int,
    nat_t: bool,
) -> int:
    """Append the native sweep's evidence and return the exchanges it sent.

    A local fault in this pass is reported through its dependency record. It
    never changes what ike-scan observed and never fails the scan.
    """
    if native is None:
        return 0
    sent = 0
    for port, via_nat_t in _plan(target, nat_t=nat_t):
        if shutdown_requested():
            break
        first = _next_attempt(evidence, nat_t=via_nat_t)
        source = _source(target, asset_id, port, nat_t=via_nat_t, first=first)
        collected = native.run(source, timeout_seconds=timeout_seconds)
        sent += native.last_probe_count
        evidence.extend(collected.evidence)
        if any(row.observation_type is ObservationType.OBSERVED for row in collected.evidence):
            break
    return sent


def native_dependencies(native: NativeIkeAdapter | None) -> tuple[ExternalToolDependency, ...]:
    """Return the native pass's runtime record, or nothing when the pass is off."""
    return () if native is None else (native.dependency(),)
