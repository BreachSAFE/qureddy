# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Unit tests for QuScore PQC readiness scoring."""

from __future__ import annotations

import pytest

from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    QuRating,
    QuScoreResult,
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
            method="quscore-v1",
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
            method="quscore-v1",
            pq_kex_points=40,  # X25519
            protocol_points=140,  # TLS 1.3
            legacy_penalty=0,
            cipher_points=110,  # AES-256-GCM
            certificate_points=40,  # ECDSA-384
            clean_legacy_bonus=30,
        )
        # 300 + 40 + 140 + 110 + 40 + 30 = 660
        assert result.score == 660
        assert result.rating == QuRating.C

    def test_hybrid_pq_with_legacy(self) -> None:
        """Hybrid PQ with legacy TLS support."""
        result = QuScoreResult(
            method="quscore-v1",
            pq_kex_points=125,  # X25519MLKEM768
            protocol_points=140,  # TLS 1.3
            legacy_penalty=-25,  # TLS 1.0/1.1 offered
            cipher_points=110,
            certificate_points=35,  # ECDSA-256
            clean_legacy_bonus=15,  # few weak
        )
        # 300 + 125 + 140 - 25 + 110 + 35 + 15 = 700
        assert result.score == 700
        assert result.rating == QuRating.B

    def test_score_clamped_to_min(self) -> None:
        """Score cannot go below 300."""
        result = QuScoreResult(
            method="quscore-v1",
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
            method="quscore-v1",
            pq_kex_points=200,  # over max
            protocol_points=150,  # over max
            legacy_penalty=0,
            cipher_points=120,  # over max
            certificate_points=100,  # over max
            clean_legacy_bonus=50,  # over max
        )
        assert result.score == QUSCORE_MAX

    @pytest.mark.parametrize(
        ("rating", "points"),
        [
            (QuRating.A_PLUS, 550),
            (QuRating.A, 475),
            (QuRating.B, 425),
            (QuRating.C, 325),
            (QuRating.D, 175),
            (QuRating.F, 0),
        ],
    )
    def test_rating_descriptions(self, rating: QuRating, points: int) -> None:
        """Exercise descriptions across the entire numeric scale."""
        result = QuScoreResult(method="quscore-v1", pq_kex_points=points)
        assert result.rating == rating
        assert isinstance(result.rating_description, str)
        assert result.rating_description
