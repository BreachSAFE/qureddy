# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check the subject and evidence of a saved mail assessment across import paths."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from qureddy.core.email_score import EmailScore

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.models import ScanResult
    from qureddy.core.quscore_factors import ScoreFactor


def _assert_factors(scan: ScanResult, factors: Sequence[ScoreFactor], *, measured: bool) -> None:
    """Keep partial measurements attributable even if the grade is withheld."""
    if measured:
        assert factors
        assert {factor.source for factor in factors} <= {row.id for row in scan.evidence}
    else:
        assert not factors


def assert_email_score(
    scan: ScanResult, scope: str, state: Literal["graded", "ungraded", "factors_only"]
) -> EmailScore:
    """A saved observation has a scope even when it cannot support a numeric grade."""
    summary = scan.summary
    score = summary.quscore
    assert isinstance(score, EmailScore)
    method = "email-policy-v3" if scope == "policy" else "email-v2"
    assert (score.method, score.scope) == (method, scope)
    assert summary.quscore_reason
    if scope == "policy" and state == "graded":
        assert "Published controls only" in summary.quscore_reason
    else:
        assert "No domain grade" in summary.quscore_reason
    assert (summary.readiness.value, summary.nist_levels) == ("unknown", None)
    if state == "graded":
        assert isinstance(score.score, int)
        assert score.rating is not None
    else:
        assert (score.score, score.rating) == (None, None)
    _assert_factors(scan, score.factors, measured=state != "ungraded")
    return score
