# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Coverage for bounded TLS 1.3 ciphersuite collection outcomes."""

from __future__ import annotations

import time

import qureddy.scanners.tls._collection as collection
from qureddy.core.models import Evidence, ObservationType, ProbeCommand, ProbeResult, ScanTarget
from qureddy.scanners.tls._collection import _probe_cipher_suite
from qureddy.scanners.tls._evidence import build_asset


def _target() -> ScanTarget:
    return ScanTarget(
        original_input="example.com",
        host="example.com",
        port=443,
        sni="example.com",
        locator="tls://example.com:443",
    )


def _evidence() -> Evidence:
    return Evidence(
        id="ev-suite",
        asset_id=build_asset(_target()).id,
        evidence_type="tls.negotiation",
        observation_type=ObservationType.OBSERVED,
        source="fixture",
        protocol_version="TLSv1.3",
        cipher_suite="TLS_AES_128_GCM_SHA256",
    )


def _collect(
    monkeypatch,
    observations: list[tuple[Evidence, ...]],
    incomplete: bool,
) -> tuple[list[Evidence], object]:
    monkeypatch.setattr(
        collection,
        "run_bounded_probes",
        lambda *_args, **_kwargs: (observations, incomplete),
    )
    return collection.collect_cipher_suite_evidence(
        object(),
        target=_target(),
        asset=build_asset(_target()),
        openssl_path="/fixture/openssl",
        runtime="openssl/3.5.7",
        timeout_seconds=1,
        probe_executor=None,
        probe_deadline=time.monotonic() + 1,
    )


def test_partial_ciphersuite_sweep_preserves_observations(monkeypatch) -> None:
    evidence, receipt = _collect(monkeypatch, [(_evidence(),)], True)

    assert len(evidence) == 1
    assert receipt.state.value == "partial"
    assert receipt.reason == "probe_timeout_after_observations"


def test_empty_ciphersuite_sweep_reports_failure(monkeypatch) -> None:
    evidence, receipt = _collect(monkeypatch, [], True)

    assert evidence == []
    assert receipt.state.value == "failed"
    assert receipt.reason == "probe_timeout_before_observation"


def test_probe_cipher_suite_uses_remaining_deadline(monkeypatch) -> None:
    probe = ProbeResult(
        command=ProbeCommand(executable="openssl", args=(), timeout_seconds=1),
        return_code=1,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        parser_input="SSL alert number 40\n",
        duration_ms=1,
    )

    class ScannerStub:
        starttls = None

        def _probe_with_retries(self, *_args, **_kwargs):
            return [probe]

    evidence, incomplete = _probe_cipher_suite(
        ScannerStub(),
        target=_target(),
        asset=build_asset(_target()),
        openssl_path="/fixture/openssl",
        runtime="openssl/3.5.7",
        timeout_seconds=1,
        cipher_suite="TLS_AES_128_GCM_SHA256",
        probe_deadline=time.monotonic() + 1,
    )

    assert len(evidence) == 1
    assert incomplete is False


def test_probe_cipher_suite_stops_before_launch_after_deadline() -> None:
    evidence, incomplete = _probe_cipher_suite(
        object(),
        target=_target(),
        asset=build_asset(_target()),
        openssl_path="/fixture/openssl",
        runtime="openssl/3.5.7",
        timeout_seconds=1,
        cipher_suite="TLS_AES_128_GCM_SHA256",
        probe_deadline=time.monotonic() - 1,
    )

    assert evidence == ()
    assert incomplete is True
