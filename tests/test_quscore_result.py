# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Unit tests for QuScore PQC readiness scoring."""

from __future__ import annotations

import pytest

from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    QuRating,
    bounded_score,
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


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (750, QuRating.A),
        (749, QuRating.B_PLUS),
        (690, QuRating.B_PLUS),
        (689, QuRating.B),
        (650, QuRating.B),
        (649, QuRating.C),
    ],
)
def test_tls_grade_boundaries(score: int, expected: QuRating) -> None:
    """The B+ band and the lower B threshold apply to TLS alone."""
    assert rating_from_score(score, tls=True) == expected


def test_score_bounds_and_policy_ceiling() -> None:
    assert bounded_score(-10) == QUSCORE_MIN
    assert bounded_score(1_000) == QUSCORE_MAX
    assert bounded_score(815, 799) == 799
    assert bounded_score(785, 799) == 785
