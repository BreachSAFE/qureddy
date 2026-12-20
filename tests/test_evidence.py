# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Evidence builder tests for parser/probe integration.

Test path:

    fake OpenSSL transcript → ``ProbeResult`` → ``Evidence``
                                      └──────→ parser failure category
"""

from __future__ import annotations

from qureddy.core.models import (
    FailureCategory,
    ObservationType,
    ProbeCommand,
    ProbeResult,
    ProbeRole,
    ScanTarget,
)
from qureddy.scanners.tls._evidence import (
    build_asset,
    evidence_from_cipher_suite_probe,
    evidence_from_probe,
)
from qureddy.scanners.tls.openssl_probe import HYBRID_GROUP, run_hybrid_probe
from tests._fake_openssl import fake_openssl


def _target() -> ScanTarget:
    return ScanTarget(
        original_input="example.com",
        host="example.com",
        port=443,
        sni="example.com",
        locator="tls://example.com:443",
    )


def test_evidence_parser_uses_full_probe_output_not_excerpt() -> None:
    """A group line beyond EXCERPT_LIMIT must not become PARSE_NO_GROUP."""
    probe = run_hybrid_probe(
        fake_openssl("openssl_long_brief_output"),
        host="example.com",
        port=443,
        sni="example.com",
    )
    evidence = evidence_from_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_group=HYBRID_GROUP,
        probe_role=ProbeRole.HYBRID_READINESS,
    )

    assert probe.stderr_excerpt
    assert "Negotiated TLS1.3 group" not in probe.stderr_excerpt
    assert "-brief" in probe.command.args
    assert evidence.negotiated_group == HYBRID_GROUP
    assert evidence.algorithm == HYBRID_GROUP
    assert evidence.primitive == "kem"
    assert evidence.parameter_set_identifier == "ML-KEM-768"
    assert evidence.nist_quantum_security_level == 3
    assert evidence.failure_category is None


def test_evidence_parser_does_not_match_across_stream_boundary() -> None:
    """A line synthesized by stdout+stderr concatenation must not parse."""
    probe = run_hybrid_probe(
        fake_openssl("openssl_stream_boundary_phantom"),
        host="example.com",
        port=443,
        sni="example.com",
    )
    evidence = evidence_from_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_group=HYBRID_GROUP,
        probe_role=ProbeRole.HYBRID_READINESS,
    )

    assert evidence.negotiated_group is None
    assert evidence.failure_category is FailureCategory.PARSE_NO_GROUP


def test_server_decline_is_not_offered_evidence() -> None:
    """Alert 40 records capability absence, not a probe failure (#868)."""
    probe = run_hybrid_probe(
        fake_openssl("openssl_handshake_failure"),
        host="example.com",
        port=443,
        sni="example.com",
    )

    evidence = evidence_from_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_group=HYBRID_GROUP,
        probe_role=ProbeRole.HYBRID_READINESS,
    )

    assert evidence.observation_type is ObservationType.NOT_OFFERED
    assert evidence.evidence_type == "tls.probe.not_offered"
    assert evidence.failure_category is None


def test_connect_failure_is_no_response_not_peer_observation() -> None:
    """A refused connection cannot prove anything about the remote peer (#896)."""
    probe = ProbeResult(
        command=ProbeCommand(executable="openssl", args=(), timeout_seconds=1),
        return_code=1,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        failure_category=FailureCategory.TARGET_CONNECT_FAILED,
        stderr_excerpt="Connection refused",
        duration_ms=1,
    )

    evidence = evidence_from_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_group=HYBRID_GROUP,
        probe_role=ProbeRole.HYBRID_READINESS,
    )

    assert evidence.observation_type is ObservationType.NO_RESPONSE
    assert evidence.failure_category is FailureCategory.TARGET_CONNECT_FAILED


def test_evidence_preserves_live_handshake_details() -> None:
    """The successful probe path must project parsed details onto Evidence."""
    transcript = (
        "Protocol version: TLSv1.3\n"
        "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
        "Hash used: SHA256\n"
        "Signature type: rsa_pss_rsae_sha256\n"
        "Peer Temp Key: X25519, 253 bits\n"
    )
    probe = ProbeResult(
        command=ProbeCommand(executable="openssl", args=(), timeout_seconds=30),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        parser_input=transcript,
        duration_ms=1,
    )

    evidence = evidence_from_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_group="X25519",
        probe_role=ProbeRole.CLASSICAL_CONTROL,
    )

    assert evidence.handshake_signature == "rsa_pss_rsae_sha256"
    assert evidence.handshake_hash == "SHA256"
    assert evidence.key_bits == 253


def test_real_probe_transcript_reaches_evidence_with_tls_fields() -> None:
    """The probe-to-parser seam preserves fields emitted by ``s_client -brief``."""
    probe = run_hybrid_probe(
        fake_openssl("openssl_long_brief_output"),
        host="example.com",
        port=443,
        sni="example.com",
    )

    evidence = evidence_from_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_group=HYBRID_GROUP,
        probe_role=ProbeRole.HYBRID_READINESS,
    )

    assert evidence.protocol_version == "TLSv1.3"
    assert evidence.cipher_suite == "TLS_AES_256_GCM_SHA384"


def test_cipher_suite_probe_uses_existing_negotiation_evidence_shape() -> None:
    transcript = "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\n"
    probe = ProbeResult(
        command=ProbeCommand(executable="openssl", args=(), timeout_seconds=30),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        parser_input=transcript,
        duration_ms=1,
    )

    evidence = evidence_from_cipher_suite_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_cipher_suite="TLS_AES_128_GCM_SHA256",
        runtime="openssl/3.5.7",
    )

    assert evidence.evidence_type == "tls.negotiation"
    assert evidence.observation_type is ObservationType.NEGOTIATED
    assert evidence.cipher_suite == "TLS_AES_128_GCM_SHA256"
    assert evidence.negotiated_group is None
    assert evidence.probe_role is ProbeRole.CIPHERSUITE_COVERAGE
    assert evidence.probe_identity == "tls13-ciphersuite"
    assert evidence.attempt_number == probe.attempt_number
    assert evidence.return_code == probe.return_code
    assert evidence.duration_ms == probe.duration_ms


def test_cipher_suite_probe_decline_keeps_suite_axis_evidence() -> None:
    probe = ProbeResult(
        command=ProbeCommand(executable="openssl", args=(), timeout_seconds=30),
        return_code=1,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        parser_input="SSL alert number 40\n",
        duration_ms=1,
    )

    evidence = evidence_from_cipher_suite_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_cipher_suite="TLS_CHACHA20_POLY1305_SHA256",
    )

    assert evidence.evidence_type == "tls.probe.not_offered"
    assert evidence.protocol_version == "TLSv1.3"
    assert evidence.cipher_suite == "TLS_CHACHA20_POLY1305_SHA256"
    assert evidence.notes == ("server declined offered ciphersuite TLS_CHACHA20_POLY1305_SHA256",)
    assert evidence.probe_identity == "tls13-ciphersuite"
    assert evidence.probe_role is ProbeRole.CIPHERSUITE_COVERAGE
    assert evidence.attempt_number == probe.attempt_number
    assert evidence.return_code == probe.return_code
    assert evidence.duration_ms == probe.duration_ms


def test_cipher_suite_probe_parse_failure_keeps_suite_axis_evidence() -> None:
    probe = ProbeResult(
        command=ProbeCommand(executable="openssl", args=(), timeout_seconds=30),
        return_code=0,
        stdout_sha256="0" * 64,
        stderr_sha256="0" * 64,
        parser_input=(
            "Protocol version: TLSv1.3\n"
            "Ciphersuite: TLS_AES_128_GCM_SHA256\n"
            "Negotiated TLS1.3 group: X25519\n"
            "Server Temp Key: ECDH, prime256v1, 256 bits\n"
        ),
        duration_ms=1,
    )

    evidence = evidence_from_cipher_suite_probe(
        asset=build_asset(_target()),
        probe=probe,
        expected_cipher_suite="TLS_AES_128_GCM_SHA256",
    )

    assert evidence.evidence_type == "tls.probe.parse"
    assert evidence.cipher_suite == "TLS_AES_128_GCM_SHA256"
    assert evidence.probe_identity == "tls13-ciphersuite"
    assert evidence.probe_role is ProbeRole.CIPHERSUITE_COVERAGE


def test_unconfirmed_suite_never_becomes_a_negotiated_asset() -> None:
    for transcript in (
        "",
        "Protocol version: TLSv1.3\n",
        "Ciphersuite: TLS_AES_128_GCM_SHA256\n",
        "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n",
        "Protocol version: TLSv1.2\nCiphersuite: TLS_AES_128_GCM_SHA256\n",
    ):
        probe = ProbeResult(
            command=ProbeCommand(executable="openssl", args=(), timeout_seconds=1),
            return_code=0,
            stdout_sha256="0" * 64,
            stderr_sha256="0" * 64,
            parser_input=transcript,
            duration_ms=1,
        )
        evidence = evidence_from_cipher_suite_probe(
            asset=build_asset(_target()),
            probe=probe,
            expected_cipher_suite="TLS_AES_128_GCM_SHA256",
        )
        assert evidence.observation_type is ObservationType.NOT_TESTABLE
        assert evidence.failure_category is FailureCategory.PARSE_AMBIGUOUS
        assert evidence.cipher_suite == "TLS_AES_128_GCM_SHA256"
        assert evidence.probe_result == probe
