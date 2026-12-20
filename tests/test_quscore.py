# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for QuScore PQC readiness scoring."""

from __future__ import annotations

import pytest

from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    QuRating,
    QuScoreResult,
    ScoreCategory,
    ScoreFactor,
    calculate_quscore,
    rating_from_score,
)


class TestRatingFromScore:
    """Test rating_from_score boundary conditions."""

    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (850, QuRating.A_PLUS),
            (800, QuRating.A_PLUS),
            (799, QuRating.A),
            (750, QuRating.A),
            (749, QuRating.B),
            (700, QuRating.B),
            (699, QuRating.C),
            (600, QuRating.C),
            (599, QuRating.D),
            (450, QuRating.D),
            (449, QuRating.F),
            (300, QuRating.F),
        ],
    )
    def test_rating_boundaries(self, score: int, expected: QuRating) -> None:
        assert rating_from_score(score) == expected


class TestQuScoreResult:
    """Test QuScoreResult model behavior."""

    def test_perfect_pqc_score(self) -> None:
        """Perfect PQC server: ML-KEM-1024, TLS 1.3, AES-256-GCM, ML-DSA-87."""
        result = QuScoreResult(
            pq_kex_points=180,
            protocol_points=140,
            legacy_penalty=0,
            cipher_points=110,
            certificate_points=90,
            clean_legacy_bonus=30,
        )
        assert result.score == 850
        assert result.rating == QuRating.A_PLUS

    def test_classical_good_score(self) -> None:
        """Strong classical: X25519, TLS 1.3, AES-256-GCM, ECDSA-384."""
        result = QuScoreResult(
            pq_kex_points=40,  # X25519
            protocol_points=140,  # TLS 1.3
            legacy_penalty=0,
            cipher_points=110,  # AES-256-GCM
            certificate_points=50,  # ECDSA-384
            clean_legacy_bonus=30,
        )
        # 300 + 40 + 140 + 110 + 50 + 30 = 670
        assert result.score == 670
        assert result.rating == QuRating.C

    def test_hybrid_pq_with_legacy(self) -> None:
        """Hybrid PQ with legacy TLS support."""
        result = QuScoreResult(
            pq_kex_points=155,  # X25519MLKEM768
            protocol_points=140,  # TLS 1.3
            legacy_penalty=-25,  # TLS 1.0/1.1 offered
            cipher_points=110,
            certificate_points=40,  # ECDSA-256
            clean_legacy_bonus=15,  # few weak
        )
        # 300 + 155 + 140 - 25 + 110 + 40 + 15 = 735
        assert result.score == 735
        assert result.rating == QuRating.B

    def test_score_clamped_to_min(self) -> None:
        """Score cannot go below 300."""
        result = QuScoreResult(
            pq_kex_points=0,
            protocol_points=0,
            legacy_penalty=-200,  # extreme penalty
            cipher_points=0,
            certificate_points=0,
            clean_legacy_bonus=0,
        )
        assert result.score == QUSCORE_MIN

    def test_score_clamped_to_max(self) -> None:
        """Score cannot exceed 850."""
        result = QuScoreResult(
            pq_kex_points=200,  # over max
            protocol_points=150,  # over max
            legacy_penalty=0,
            cipher_points=120,  # over max
            certificate_points=100,  # over max
            clean_legacy_bonus=50,  # over max
        )
        assert result.score == QUSCORE_MAX

    def test_rating_descriptions(self) -> None:
        """Each rating has a description."""
        for rating in QuRating:
            result = QuScoreResult(pq_kex_points=0, protocol_points=0)
            # Force different ratings
            if rating == QuRating.A_PLUS:
                result = QuScoreResult(
                    pq_kex_points=180,
                    protocol_points=140,
                    cipher_points=110,
                    certificate_points=90,
                    clean_legacy_bonus=30,
                )
            elif rating == QuRating.A:
                result = QuScoreResult(
                    pq_kex_points=180,
                    protocol_points=140,
                    cipher_points=110,
                    certificate_points=25,
                    clean_legacy_bonus=30,
                )
            elif rating == QuRating.B:
                result = QuScoreResult(
                    pq_kex_points=155,
                    protocol_points=140,
                    cipher_points=110,
                    certificate_points=25,
                    clean_legacy_bonus=0,
                )
            elif rating == QuRating.C:
                result = QuScoreResult(
                    pq_kex_points=40,
                    protocol_points=140,
                    cipher_points=110,
                    certificate_points=25,
                    clean_legacy_bonus=0,
                )
            elif rating == QuRating.D:
                result = QuScoreResult(
                    pq_kex_points=0,
                    protocol_points=70,
                    cipher_points=50,
                    certificate_points=25,
                    clean_legacy_bonus=0,
                )
            else:  # F
                result = QuScoreResult(
                    pq_kex_points=0,
                    protocol_points=0,
                    cipher_points=0,
                    certificate_points=0,
                    clean_legacy_bonus=0,
                )
            assert result.rating_description
            assert isinstance(result.rating_description, str)


class TestCalculateQuscore:
    """Test calculate_quscore from evidence."""

    def test_empty_evidence(self) -> None:
        """Empty evidence returns base score + clean legacy bonus."""
        result = calculate_quscore([])
        # 300 base + 30 clean legacy bonus (zero weak ciphers)
        assert result.score == 330
        assert result.rating == QuRating.F

    def test_pq_kex_negotiated(self) -> None:
        """PQ KEX negotiated gets full points."""
        evidence = [
            {"expected_group": "X25519MLKEM768", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.pq_kex_points == 155
        assert "X25519MLKEM768" in result.pq_groups_accepted

    def test_pq_kex_offered_partial_credit(self) -> None:
        """PQ KEX offered but not negotiated gets 80% points."""
        evidence = [
            {"expected_group": "ML-KEM-1024", "observation_type": "offered"},
        ]
        result = calculate_quscore(evidence)
        # 180 * 0.8 = 144
        assert result.pq_kex_points == 144

    def test_ml_kem_1024_full_points(self) -> None:
        """ML-KEM-1024 negotiated earns maximum 180 points."""
        evidence = [
            {"expected_group": "ML-KEM-1024", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.pq_kex_points == 180

    def test_classical_kex_fallback(self) -> None:
        """Classical KEX earns fallback points."""
        evidence = [
            {"expected_group": "X25519", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.pq_kex_points == 40

    def test_protocol_tls13(self) -> None:
        """TLS 1.3 earns full protocol points."""
        evidence = [
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.protocol_points == 140

    def test_protocol_tls12(self) -> None:
        """TLS 1.2 earns partial protocol points."""
        evidence = [
            {"protocol_version": "TLSv1.2", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.protocol_points == 70

    def test_legacy_protocol_penalty_negotiated(self) -> None:
        """Legacy protocol negotiated incurs full penalty."""
        evidence = [
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.legacy_penalty < 0
        # TLSv1 negotiated = -30
        assert -30 in [f.points for f in result.factors if "penalty" in f.factor.lower()]

    def test_legacy_protocol_penalty_offered(self) -> None:
        """Legacy protocol offered incurs partial penalty."""
        evidence = [
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1", "observation_type": "offered"},
        ]
        result = calculate_quscore(evidence)
        # TLSv1 offered = -15
        assert result.legacy_penalty == -15

    def test_strong_cipher_aes_256_gcm(self) -> None:
        """AES-256-GCM earns full cipher points."""
        evidence = [
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.cipher_points == 110

    def test_strong_cipher_chacha20(self) -> None:
        """ChaCha20 earns full cipher points."""
        evidence = [
            {
                "cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
                "observation_type": "negotiated",
            },
        ]
        result = calculate_quscore(evidence)
        assert result.cipher_points == 110

    def test_weak_cipher_penalty_negotiated(self) -> None:
        """Weak cipher negotiated incurs full penalty."""
        evidence = [
            {"cipher_suite": "DES-CBC3-SHA", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert "3DES" in result.weak_ciphers_found

    def test_weak_cipher_penalty_offered(self) -> None:
        """Weak cipher offered incurs partial penalty."""
        evidence = [
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
            {"cipher_suite": "RC4-SHA", "observation_type": "offered"},
        ]
        result = calculate_quscore(evidence)
        assert "RC4" in result.weak_ciphers_found

    def test_certificate_ecdsa(self) -> None:
        """ECDSA-256 certificate scores correctly."""
        evidence = [
            {"signature_algorithm": "ECDSA-256"},
        ]
        result = calculate_quscore(evidence)
        assert result.certificate_points == 40
        assert result.certificate_algorithm == "ECDSA-256"

    def test_certificate_ml_dsa(self) -> None:
        """ML-DSA-87 certificate earns maximum points."""
        evidence = [
            {"signature_algorithm": "ML-DSA-87"},
        ]
        result = calculate_quscore(evidence)
        assert result.certificate_points == 90
        assert result.certificate_algorithm == "ML-DSA-87"

    def test_clean_legacy_bonus_zero_weak(self) -> None:
        """Zero weak ciphers earns full bonus."""
        evidence = [
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
        ]
        result = calculate_quscore(evidence)
        assert result.clean_legacy_bonus == 30

    def test_clean_legacy_bonus_few_weak(self) -> None:
        """1-3 weak ciphers earns partial bonus."""
        evidence = [
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
            {"cipher_suite": "DES-CBC3-SHA", "observation_type": "offered"},
        ]
        result = calculate_quscore(evidence)
        assert result.clean_legacy_bonus == 15

    def test_clean_legacy_bonus_many_weak(self) -> None:
        """4+ weak ciphers earns no bonus."""
        evidence = [
            {"cipher_suite": "DES-CBC-SHA", "observation_type": "offered"},
            {"cipher_suite": "DES-CBC3-SHA", "observation_type": "offered"},
            {"cipher_suite": "RC4-SHA", "observation_type": "offered"},
            {"cipher_suite": "NULL-SHA", "observation_type": "offered"},
        ]
        result = calculate_quscore(evidence)
        assert result.clean_legacy_bonus == 0

    def test_google_like_profile(self) -> None:
        """Google-like profile: hybrid PQ, TLS 1.3, some legacy."""
        evidence = [
            {"expected_group": "X25519MLKEM768", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1.2", "observation_type": "offered"},
            {"protocol_version": "TLSv1.1", "observation_type": "offered"},
            {"protocol_version": "TLSv1", "observation_type": "offered"},
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
            {"cipher_suite": "DES-CBC3-SHA", "observation_type": "offered"},
            {"signature_algorithm": "ECDSA-256"},
        ]
        result = calculate_quscore(evidence)
        # Should be in B range (700-749)
        assert 650 <= result.score <= 750
        assert result.rating in (QuRating.B, QuRating.C)

    def test_badssl_like_profile(self) -> None:
        """badssl-like profile: classical, TLS 1.0, many weak ciphers."""
        evidence = [
            {"expected_group": "secp256r1", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1", "observation_type": "negotiated"},
            {"cipher_suite": "DES-CBC-SHA", "observation_type": "negotiated"},
            {"cipher_suite": "RC4-SHA", "observation_type": "offered"},
            {"cipher_suite": "NULL-SHA", "observation_type": "offered"},
            {"cipher_suite": "EXPORT-DES-CBC-SHA", "observation_type": "offered"},
            {"signature_algorithm": "RSA-2048"},
        ]
        result = calculate_quscore(evidence)
        # Should be in F or D range
        assert result.score < 600
        assert result.rating in (QuRating.F, QuRating.D)


class TestScoreFactor:
    """Test ScoreFactor model."""

    def test_factor_frozen(self) -> None:
        """ScoreFactor is immutable."""
        factor = ScoreFactor(
            category=ScoreCategory.PQ_KEX,
            factor="ML-KEM-1024",
            points=180,
        )
        with pytest.raises(Exception):  # ValidationError or AttributeError
            factor.points = 0  # type: ignore[misc]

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
            ("x25519mlkem768", 155),
            ("X25519MLKEM768", 155),
            ("X25519_MLKEM768", 155),
            # Note: "x25519_mlkem_768" is not normalized (extra underscores)
            ("secp384r1mlkem1024", 170),
            ("SecP384r1MLKEM1024", 170),
            ("mlkem1024", 180),
            ("ML-KEM-1024", 180),
            ("x25519", 40),
            ("X25519", 40),
            ("curve25519", 40),
        ],
    )
    def test_kex_group_normalization(self, input_group: str, expected_points: int) -> None:
        evidence = [{"expected_group": input_group, "observation_type": "negotiated"}]
        result = calculate_quscore(evidence)
        assert result.pq_kex_points == expected_points

    @pytest.mark.parametrize(
        ("cipher", "expected_strong"),
        [
            ("TLS_AES_256_GCM_SHA384", "AES-256-GCM"),
            ("ECDHE-RSA-AES256-GCM-SHA384", "AES-256-GCM"),
            ("TLS_CHACHA20_POLY1305_SHA256", "CHACHA20-POLY1305"),
            ("ECDHE-ECDSA-CHACHA20-POLY1305", "CHACHA20-POLY1305"),
            ("TLS_AES_128_GCM_SHA256", "AES-128-GCM"),
        ],
    )
    def test_cipher_extraction(self, cipher: str, expected_strong: str) -> None:
        evidence = [{"cipher_suite": cipher, "observation_type": "negotiated"}]
        result = calculate_quscore(evidence)
        # Check that we got points matching the expected cipher
        from qureddy.core.quscore import CIPHER_POINTS

        assert result.cipher_points == CIPHER_POINTS[expected_strong]


def _pydantic_supports_exclude_if() -> bool:
    """Check if Pydantic version supports exclude_if argument."""
    import pydantic
    version = tuple(int(x) for x in pydantic.__version__.split(".")[:2])
    return version >= (2, 11)


# Skip reason for ScanSummary integration tests
_PYDANTIC_SKIP_REASON = "Requires Pydantic 2.11+ for exclude_if support in models.py"


class TestScanSummaryIntegration:
    """Test QuScore integration with ScanSummary.

    These tests require Pydantic 2.11+ for exclude_if support in models.py.
    They will be skipped on older Pydantic versions.
    """

    def test_quscore_in_scan_summary(self) -> None:
        """QuScore is present in ScanSummary when quscore field is set."""
        try:
            from qureddy.core.models import ScanSummary, Readiness
        except TypeError as e:
            if "exclude_if" in str(e):
                pytest.skip(_PYDANTIC_SKIP_REASON)
            raise

        quscore = calculate_quscore([
            {"expected_group": "X25519MLKEM768", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
            {"signature_algorithm": "ECDSA-256"},
        ])

        summary = ScanSummary(
            target="tls://example.com:443",
            finding_count=3,
            readiness=Readiness.QUANTUM_SAFE,
            quscore=quscore,
        )

        assert summary.quscore is not None
        assert summary.quscore.score == 775
        assert summary.quscore.rating == QuRating.A

    def test_quscore_json_serialization(self) -> None:
        """QuScore serializes correctly in JSON output."""
        try:
            from qureddy.core.models import ScanSummary, Readiness
        except TypeError as e:
            if "exclude_if" in str(e):
                pytest.skip(_PYDANTIC_SKIP_REASON)
            raise

        quscore = calculate_quscore([
            {"expected_group": "ML-KEM-1024", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1.3", "observation_type": "negotiated"},
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "negotiated"},
            {"signature_algorithm": "ML-DSA-87"},
        ])

        summary = ScanSummary(
            target="tls://example.com:443",
            finding_count=0,
            readiness=Readiness.QUANTUM_SAFE,
            quscore=quscore,
        )

        data = summary.model_dump(mode="json")
        assert "quscore" in data
        assert data["quscore"]["score"] == 850
        assert data["quscore"]["rating"] == "A+"
        assert data["quscore"]["rating_description"] == "PQ-ready with ML-KEM and ML-DSA, TLS 1.3 only"

    def test_quscore_excluded_when_none(self) -> None:
        """QuScore field is excluded from JSON when None."""
        try:
            from qureddy.core.models import ScanSummary, Readiness
        except TypeError as e:
            if "exclude_if" in str(e):
                pytest.skip(_PYDANTIC_SKIP_REASON)
            raise

        summary = ScanSummary(
            target="tls://example.com:443",
            finding_count=0,
            readiness=Readiness.UNKNOWN,
            quscore=None,
        )

        data = summary.model_dump(mode="json")
        assert "quscore" not in data
