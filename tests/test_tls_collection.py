# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Coverage for bounded TLS 1.3 ciphersuite collection outcomes."""

from __future__ import annotations

import time

import qureddy.scanners.tls._collection as collection
from qureddy.core.models import (
    Evidence,
    FailureCategory,
    ObservationType,
    ProbeCommand,
    ProbeResult,
    ProbeRole,
    ScanTarget,
)
from qureddy.scanners.tls._collection import _probe_cipher_suite
from qureddy.scanners.tls._evidence import build_asset
from qureddy.scanners.tls._optional_axes import _certificate_group
from qureddy.scanners.tls.openssl_probe import TLS13_CIPHERSUITES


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


def test_ciphersuite_sweep_uses_stable_independent_candidate_order(monkeypatch) -> None:
    seen: list[str] = []

    def fake_probe(_scanner, *, cipher_suite: str, **_kwargs):
        seen.append(cipher_suite)
        return (_evidence(),), False

    def fake_scheduler(candidates, probe, **_kwargs):
        assert tuple(candidates) == TLS13_CIPHERSUITES
        return [probe(index, candidate)[0] for index, candidate in enumerate(candidates)], False

    monkeypatch.setattr(collection, "_probe_cipher_suite", fake_probe)
    monkeypatch.setattr(collection, "run_bounded_probes", fake_scheduler)

    evidence, receipt = collection.collect_cipher_suite_evidence(
        object(),
        target=_target(),
        asset=build_asset(_target()),
        openssl_path="/fixture/openssl",
        runtime="openssl/3.5.7",
        timeout_seconds=1,
        probe_executor=None,
        probe_deadline=time.monotonic() + 1,
    )

    assert seen == list(TLS13_CIPHERSUITES)
    assert len(evidence) == len(TLS13_CIPHERSUITES)
    assert receipt.state.value == "complete"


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
    assert evidence[0].probe_identity == "tls13-ciphersuite"
    assert evidence[0].probe_role is ProbeRole.CIPHERSUITE_COVERAGE
    assert evidence[0].attempt_number == probe.attempt_number
    assert evidence[0].return_code == probe.return_code
    assert evidence[0].duration_ms == probe.duration_ms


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


def test_suite_coverage_uses_the_final_attempt_and_keeps_local_errors(monkeypatch) -> None:
    category = FailureCategory.LOCAL_OPENSSL_LACKS_CIPHERSUITE
    error = _evidence().model_copy(
        update={
            "failure_category": category,
            "observation_type": ObservationType.NOT_TESTABLE,
            "return_code": 1,
        }
    )
    _, failed = _collect(monkeypatch, [(error,)], True)
    assert failed.state.value == "failed"
    assert failed.reason == "probe_not_testable"
    assert failed.failure_category is category
    _, partial = _collect(monkeypatch, [(_evidence(),), (error,)], True)
    assert partial.state.value == "partial"
    assert partial.failure_category is category
    _, recovered = _collect(monkeypatch, [(error, _evidence())], False)
    assert recovered.state.value == "complete"
    assert recovered.failure_category is None


def test_certificate_group_requires_matching_handshake() -> None:
    """Reject a requested group without a confirmed negotiation for this scan."""
    asset = build_asset(_target())
    found = _evidence().model_copy(
        update={
            "asset_id": asset.id,
            "runtime": "modern",
            "observation_type": ObservationType.NEGOTIATED,
            "expected_group": "MLKEM1024",
            "negotiated_group": "MLKEM1024",
        }
    )
    rejected = [
        found.model_copy(update={"runtime": "legacy"}),
        found.model_copy(update={"asset_id": "other"}),
        found.model_copy(update={"negotiated_group": "X25519"}),
        found.model_copy(update={"expected_group": None}),
        found.model_copy(update={"failure_category": FailureCategory.PARSE_AMBIGUOUS}),
    ]
    assert _certificate_group(rejected, asset, "modern") is None
    assert _certificate_group([*rejected, found], asset, "modern") == "MLKEM1024"
