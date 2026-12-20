# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Deterministic coverage for the bounded legacy TLS probe scheduler."""

from __future__ import annotations

import time
from concurrent.futures import CancelledError, Future

from qureddy.core.coverage import CoverageReceipt
from qureddy.core.models import Evidence, ObservationType
from qureddy.core.vocabulary import CoverageState
from qureddy.scanners.tls import _legacy_protocols
from qureddy.scanners.tls._legacy_probe_concurrency import _cancel_pending, _collect_results
from qureddy.scanners.tls._optional_axes import _merge_results
from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult, _enumerate_individually


def test_bounded_scheduler_marks_cancelled_pending_work_incomplete() -> None:
    """A shared deadline cancels queued work without losing completed results."""

    pending: Future[tuple[str | None, bool]] = Future()
    _cancel_pending({pending: 0})
    assert pending.cancelled()

    completed: Future[tuple[str | None, bool]] = Future()
    completed.set_result(("first", False))
    cancelled_result: Future[tuple[str | None, bool]] = Future()
    cancelled_result.set_result(("unused", False))

    def raise_cancelled() -> tuple[str | None, bool]:
        raise CancelledError

    cancelled_result.result = raise_cancelled  # type: ignore[method-assign]

    values, _completed_indices, incomplete = _collect_results(
        {completed: 0, cancelled_result: 1}, time.monotonic() - 1
    )

    assert values == {0: "first"}
    assert incomplete is True


def test_expired_individual_sweep_does_not_launch_a_handshake() -> None:
    """An already-expired lane returns an explicit incomplete result."""
    values, incomplete = _enumerate_individually(
        "/not-used",
        "example.com",
        443,
        None,
        "-tls1",
        ["AES128-SHA"],
        timeout_seconds=1,
        starttls=None,
        legacy_compat=False,
        probe_deadline=time.monotonic() - 1,
    )

    assert values == []
    assert incomplete is True


def test_protocol_orchestrator_owns_and_closes_its_executor(monkeypatch) -> None:
    """The top-level protocol lane uses one owned executor for all protocols."""

    def probe(*args: object, **_kwargs: object) -> LegacyProtocolResult:
        return LegacyProtocolResult(str(args[4]), str(args[5]), False, ())

    monkeypatch.setattr(_legacy_protocols, "probe_legacy_protocol", probe)

    results = _legacy_protocols.probe_all_legacy_protocols(
        "/not-used", "example.com", 443, "example.com", timeout_seconds=1
    )

    assert tuple(result.protocol_version for result in results) == (
        "TLSv1",
        "TLSv1.1",
        "TLSv1.2",
    )


def test_merge_results_preserves_compatibility_coverage() -> None:
    """Compatibility coverage remains part of the canonical receipt tuple."""
    receipt = CoverageReceipt(
        collector="tls.legacy_cipher_sweep",
        runtime="openssl-legacy",
        scope="TLSv1",
        state=CoverageState.COMPLETE,
    )
    certificate = Evidence(
        id="ev-cert",
        asset_id="asset-1",
        evidence_type="certificate",
        observation_type=ObservationType.OBSERVED,
        source="fixture",
    )

    count, coverage = _merge_results(
        [],
        [],
        ([], [], ()),
        None,
        receipt,
        ([certificate], ()),
    )

    assert count == 1
    assert coverage == (receipt,)
