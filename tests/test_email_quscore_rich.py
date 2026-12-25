# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved email fixtures -> Rich assessment -> independently attributed score tables.

A policy may accompany a message, delivery or provider report. The assessment
must preserve each subject and its limits before the collector inventory.
"""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from rich.cells import cell_len
from rich.console import Console

from qureddy.core.email_score import EmailScore
from qureddy.output.rich4.assessment import print_outcome
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_EMAIL = Path(__file__).parent / "fixtures/email"
_PROFILE = _EMAIL / "profiles/qureddy.test.json"


def _sections(result: ScanResult, *, verbosity: int = 0) -> tuple[str, str]:
    stream = StringIO()
    print_outcome(Console(file=stream, width=80, highlight=False), result, verbosity=verbosity)
    report = stream.getvalue()
    assert max(map(cell_len, report.splitlines())) <= 80
    assessment, heading, observations = report.partition("Key observations")
    assert heading
    return " ".join(assessment.split()), " ".join(observations.split())


def _mixed(tmp_path: Path, scope: str) -> ScanResult:
    profile = json.loads(_PROFILE.read_bytes())
    if scope == "provider":
        profile["postmaster"] = {
            "domain": "qureddy.test",
            "compliance": {"ENCRYPTION": "COMPLIANT"},
        }
    else:
        local = json.loads((_EMAIL / "delivery.json").read_bytes())["local"]
        if scope == "message":
            del local["transport"]
        profile["local"] = local
    source = tmp_path / "mixed.json"
    source.write_text(json.dumps(profile), encoding="utf-8")
    return import_email(None, source)


def _primary(result: ScanResult) -> EmailScore:
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    return score


def _grade(score: EmailScore) -> str:
    assert score.rating is not None
    return f"{score.score} ({score.rating.value})"


def test_dns_only_uses_the_primary_grade_and_one_policy_table() -> None:
    result = import_email(None, _PROFILE)
    assessment, factors = _sections(result)
    policy = _primary(result)
    assert f"QuScore {_grade(policy)} · Email policy" in assessment
    assert "Policy QuScore" not in assessment
    assert "SMTP TLS points" not in assessment
    assert factors.count("Email policy · 300 base points") == 1
    assert "scaled" not in factors


@pytest.mark.parametrize(
    ("scope", "subject"),
    [("message", "Email message"), ("delivery", "Email delivery"), ("provider", "Provider report")],
)
def test_mixed_grades_stay_at_the_top(tmp_path: Path, scope: str, subject: str) -> None:
    result = _mixed(tmp_path, scope)
    policy = result.summary.policy_score
    assert policy is not None
    assessment, factors = _sections(result)
    label = f"Policy QuScore {_grade(policy)} · Email policy"
    primary_label = f"QuScore {_grade(_primary(result))} · {subject}"
    assert assessment.index(primary_label) < assessment.index(label) < assessment.index("Readiness")
    assert f"Policy limitation {policy.limitation}" in assessment
    if scope == "delivery":
        assert f"SMTP TLS points {_primary(result).smtp_tls_points}" in assessment
    assert factors.index(f"{subject} · 300 base points") < factors.index(
        "Email policy · 300 base points"
    )


def test_provider_grade_cannot_fill_in_a_negotiated_session(tmp_path: Path) -> None:
    assessment, _ = _sections(_mixed(tmp_path, "provider"))
    assert "SMTP TLS points" not in assessment
    assert "TLS peer check" not in assessment


def test_policy_factors_and_sources_stay_with_their_own_grade(tmp_path: Path) -> None:
    result = _mixed(tmp_path, "delivery")
    policy = result.summary.policy_score
    assert policy is not None
    assert policy.factors
    _, factors = _sections(result)
    before, title, details = factors.partition("Email policy · 300 base points")
    assert title
    _, verbose = _sections(result, verbosity=1)
    attributed = "".join(verbose.partition(title)[2].split())
    for factor in policy.factors:
        contribution = f"{factor.points:+d} {factor.factor}"
        assert contribution in details
        assert contribution not in before
        assert factor.source
        assert factor.source in attributed
        assert factor.source not in "".join(details.split())


@pytest.mark.parametrize(
    ("verified", "grade", "points"), [(True, "606 (C)", 50), (False, "361 (F)", 10)]
)
def test_message_points_have_their_own_scale(verified: bool, grade: str, points: int) -> None:
    key = _EMAIL / "delivery-key.txt" if verified else None
    result = import_email(None, _EMAIL / "delivery.eml", key_file=key)
    assessment, factors = _sections(result)
    assert f"QuScore {grade} · Email message" in assessment
    assert "Policy QuScore" not in assessment
    assert "SMTP TLS points" not in assessment
    assert _primary(result).limitation in assessment
    assert f"{points}/90 scaled to 300-850" in factors


def test_unchecked_declaration_stays_provisional_beside_the_grade() -> None:
    assessment, _ = _sections(import_email(None, _EMAIL / "delivery.eml"))
    assert "provisional" in assessment.lower()
    assert "DKIM verdict unchecked" in assessment
