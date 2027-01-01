# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Unit tests for QuScore PQC readiness scoring."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography import x509
from pydantic import ValidationError

from qureddy.core.certificate import CertificateDetails
from qureddy.core.models import Evidence, FailureCategory, ObservationType, Readiness, ScanSummary
from qureddy.core.quscore import (
    QUSCORE_MIN,
    QuRating,
    ScoreCategory,
    ScoreFactor,
    calculate_quscore,
)
from tests._quscore_issuer import _self_signed
from tests.output_fixture import _build_result


@pytest.fixture
def session() -> Evidence:
    return _build_result().evidence[0]


def _legacy_path(asset_id: str, state: ObservationType, version: str, cipher: str) -> Evidence:
    kind = "tls.legacy.cipher" if state == ObservationType.OFFERED else "tls.negotiation"
    return Evidence(
        id="legacy",
        asset_id=asset_id,
        source="test",
        evidence_type=kind,
        observation_type=state,
        protocol_version=version,
        cipher_suite=cipher,
    )


class TestCalculateQuscore:
    def test_empty_evidence(self) -> None:
        assert calculate_quscore([]) is None

    def test_pq_kex_negotiated(self, session: Evidence) -> None:
        score = calculate_quscore([session])
        assert score is not None
        assert (score.score, score.status, score.rating) == (675, "provisional", None)
        assert score.pq_groups_accepted == ("X25519MLKEM768",)
        assert [(f.category, f.points, f.source) for f in score.factors] == [
            (ScoreCategory.PQ_KEX, 125, session.id),
            (ScoreCategory.PROTOCOL, 140, session.id),
            (ScoreCategory.CIPHER, 110, session.id),
        ]

    def test_unverified_paths(self, session: Evidence) -> None:
        offered = session.model_copy(update={"observation_type": ObservationType.OFFERED})
        expected = session.model_copy(
            update={"negotiated_group": None, "expected_group": "MLKEM1024"}
        )
        partial = session.model_copy(update={"id": "other", "cipher_suite": None})
        foreign = session.model_copy(update={"id": "foreign", "asset_id": "another-endpoint"})
        failed = session.model_copy(update={"failure_category": FailureCategory.TARGET_SCAN_FAILED})
        assert calculate_quscore([offered]) is None
        assert calculate_quscore([failed]) is None
        assert calculate_quscore([expected, partial]) is None
        assert calculate_quscore([session, foreign]) is None

    def test_classical_kex_fallback(self) -> None:
        hybrid, classical = _build_result().evidence
        score = calculate_quscore([classical, hybrid])
        assert score is not None
        assert score == calculate_quscore([hybrid, classical])
        assert [
            (f.points, f.source) for f in score.factors if f.category == ScoreCategory.EXPOSURE
        ] == [(-30, classical.id)]

    @pytest.mark.parametrize("state", [ObservationType.NEGOTIATED, ObservationType.OFFERED])
    def test_legacy_protocol_penalty(self, session: Evidence, state: ObservationType) -> None:
        legacy = _legacy_path(session.asset_id, state, "TLSv1", "DES-CBC3-SHA")
        weak = calculate_quscore([legacy])
        assert weak is not None
        assert weak.score == QUSCORE_MIN
        repeat = legacy.model_copy(update={"id": "repeat"})
        score = calculate_quscore([session, repeat, legacy])
        assert score is not None
        assert score.score == 620
        assert score.weak_ciphers_found == ("3DES",)
        assert [
            (f.points, f.source) for f in score.factors if f.category == ScoreCategory.EXPOSURE
        ] == [(-20, legacy.id), (-35, legacy.id)]

    @pytest.mark.parametrize(
        ("state", "points"), [(ObservationType.NEGOTIATED, -50), (ObservationType.OFFERED, -25)]
    )
    def test_weak_cipher_penalty(self, state: ObservationType, points: int) -> None:
        row = _legacy_path("endpoint", state, "TLSv1.2", "RC4-SHA")
        score = calculate_quscore([row])
        assert score is not None
        assert score.weak_ciphers_found == ("RC4",)
        assert [(f.category, f.points) for f in score.factors] == [
            (ScoreCategory.PROTOCOL, 70),
            (ScoreCategory.CIPHER, points),
        ]

    @pytest.mark.parametrize(
        ("signature", "label", "points"),
        [
            ("ecdsa-with-SHA256", "ECDSA-256", 35),
            ("ML-DSA-87", "ML-DSA-87", 90),
        ],
    )
    def test_certificate_credit(
        self, session: Evidence, signature: str, label: str, points: int
    ) -> None:
        pq = signature == "ML-DSA-87"
        pem = (
            (Path(__file__).parent / "fixtures/certs/ml_dsa_87.pem").read_text()
            if pq
            else _self_signed()
        )
        cert = x509.load_pem_x509_certificate(pem.encode())
        leaf = Evidence(
            id="leaf",
            asset_id=session.asset_id,
            source="test",
            evidence_type="tls.cert.signature",
            observation_type=ObservationType.OBSERVED,
            algorithm=signature,
            certificate=CertificateDetails.model_validate(
                {
                    "pem": pem,
                    "serial_number": f"{cert.serial_number:X}",
                    "not_valid_before": cert.not_valid_before_utc.isoformat(),
                    "not_valid_after": cert.not_valid_after_utc.isoformat(),
                    "signature_algorithm": signature,
                    "is_self_signed": True,
                    "is_post_quantum_signature": pq,
                    "certificate_role": "leaf",
                }
            ),
        )
        assert calculate_quscore([leaf]) is None
        score = calculate_quscore([session, leaf])
        assert score is not None
        assert score.certificate_algorithm == label
        assert [
            (f.points, f.source) for f in score.factors if f.category == ScoreCategory.CERTIFICATE
        ] == [(points, leaf.id)]
        assert (score.raw_score, score.score, score.rating) == (675 + points, 689, QuRating.B)


class TestScoreFactor:
    """Test ScoreFactor model."""

    def test_factor_frozen(self) -> None:
        """ScoreFactor is immutable."""
        factor = ScoreFactor(
            category=ScoreCategory.PQ_KEX,
            factor="ML-KEM-1024",
            points=180,
        )
        with pytest.raises(ValidationError):
            factor.points = 0

    def test_factor_with_source(self) -> None:
        """ScoreFactor can include source reference."""
        factor = ScoreFactor(
            category=ScoreCategory.CIPHER,
            factor="AES-256-GCM",
            points=110,
            source="evidence-id-123",
        )
        assert factor.source == "evidence-id-123"


class TestNormalization:
    """Test algorithm name normalization."""

    @pytest.mark.parametrize(
        ("input_group", "expected_points"),
        [
            ("x25519mlkem768", 125),
            ("X25519MLKEM768", 125),
            ("X25519_MLKEM768", 125),
            ("x25519_mlkem_768", 125),
            ("secp384r1mlkem1024", 175),
            ("SecP384r1MLKEM1024", 175),
            ("mlkem1024", 180),
            ("ML-KEM-1024", 180),
            ("x25519", 40),
            ("X25519", 40),
            ("curve25519", 40),
        ],
    )
    def test_kex_group_normalization(
        self, session: Evidence, input_group: str, expected_points: int
    ) -> None:
        row = session.model_copy(update={"negotiated_group": input_group, "probe_result": None})
        score = calculate_quscore([row])
        assert score is not None
        assert [
            (f.points, f.source) for f in score.factors if f.category == ScoreCategory.PQ_KEX
        ] == [(expected_points, row.id)]

    @pytest.mark.parametrize(
        ("cipher", "family", "points"),
        [
            ("TLS_AES_256_GCM_SHA384", "AES-256-GCM", 110),
            ("ECDHE-RSA-AES256-GCM-SHA384", "AES-256-GCM", 110),
            ("TLS_CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305", 95),
            ("ECDHE-ECDSA-CHACHA20-POLY1305", "CHACHA20-POLY1305", 95),
            ("TLS_AES_128_GCM_SHA256", "AES-128-GCM", 75),
        ],
    )
    def test_cipher_extraction(self, cipher: str, family: str, points: int) -> None:
        row = Evidence(
            id="cipher",
            asset_id="endpoint",
            source="test",
            evidence_type="tls.negotiation",
            observation_type=ObservationType.NEGOTIATED,
            protocol_version="TLSv1.3" if cipher.startswith("TLS_") else "TLSv1.2",
            cipher_suite=cipher,
            negotiated_group="X25519",
        )
        score = calculate_quscore([row])
        assert score is not None
        assert [
            (f.factor, f.points) for f in score.factors if f.category == ScoreCategory.CIPHER
        ] == [(family, points)]


class TestScanSummaryIntegration:
    def test_quscore_json_serialization(self) -> None:
        result = _build_result()
        data = result.summary.model_dump(mode="json")["quscore"]
        assert data["method"] == "quscore-tls-v2"
        assert (data["score"], data["status"], data["rating"]) == (645, "provisional", None)
        assert {f["source"] for f in data["factors"]} == {row.id for row in result.evidence}

    def test_quscore_excluded_when_none(self) -> None:
        """QuScore field is excluded from JSON when None."""
        summary = ScanSummary(
            target="tls://example.com:443",
            finding_count=0,
            readiness=Readiness.UNKNOWN,
            quscore=None,
        )

        data = summary.model_dump(mode="json")
        assert "quscore" not in data
