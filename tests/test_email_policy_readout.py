# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS profile → scoped ScanResult → Rich assessment before collector details."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from rich.cells import cell_len

from qureddy.core.email_score import EmailScore
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_EMAIL = Path(__file__).parent / "fixtures/email"
_PROFILE = _EMAIL / "profiles/qureddy.test.json"


def _assessment(result: ScanResult, *, verbosity: int = 0) -> str:
    stream = StringIO()
    render_rich4(result, stream, verbosity=verbosity)
    report, marker, _ = stream.getvalue().partition("Collectors")
    assert marker
    assert max(map(cell_len, report.splitlines())) <= 80
    return " ".join(report.partition("Assessment")[2].split())


def _assert_policy_score(result: ScanResult, text: str) -> None:
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.scope == "policy"
    assert score.score is None
    assert f"QuScore Email policy · {score.status.capitalize()} cryptographic evidence" in text
    assert result.summary.quscore_reason
    assert result.summary.quscore_reason in text


@pytest.mark.parametrize("verbosity", [0, 3])
def test_policy_explains_the_ungraded_scope_before_collectors(verbosity: int) -> None:
    """A published policy cannot fill in a delivery or an empty inventory."""
    result = import_email(None, _PROFILE)
    original = result.model_dump_json()
    text = _assessment(result, verbosity=verbosity)
    _assert_policy_score(result, text)
    assert "No saved delivery" in text
    interpretation = result.summary.interpretation
    assert interpretation
    assert text.count(interpretation.headline) == 1
    assert text.count(interpretation.recommended_action) == 1
    assert result.model_dump_json() == original


@pytest.mark.parametrize("verbosity", [0, 3])
def test_policy_omits_duplicate_status_and_empty_inventory(verbosity: int) -> None:
    """Only populated factors belong in the policy assessment."""
    text = _assessment(import_email(None, _PROFILE), verbosity=verbosity)
    for field in (
        "Assessment status",
        "CWE exposure",
        "NIST inventory",
        "points",
        "DKIM",
        "TLS signatures",
    ):
        assert field not in text


def test_delivery_coverage_reason_comes_from_the_result() -> None:
    """Collector names can differ, and the renderer must preserve literal receipt text."""
    result = import_email(None, _PROFILE)
    reason = "Delivery [unavailable] in this source"
    coverage = tuple(
        item.model_copy(update={"collector": "DNS", "reason": reason})
        if item.scope == "Delivery"
        else item
        for item in result.coverage
    )
    text = _assessment(result.model_copy(update={"coverage": coverage}))
    assert text.count(reason) == 1
    assert "No saved delivery" not in text


def _combined_result(tmp_path: Path) -> ScanResult:
    """Combine the two saved fixtures without changing either evidence set."""
    profile = json.loads(_PROFILE.read_bytes())
    profile["local"] = json.loads((_EMAIL / "delivery.json").read_bytes())["local"]
    path = tmp_path / "combined.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return import_email(None, path)


def test_dns_alongside_a_delivery_keeps_the_measured_grade(tmp_path: Path) -> None:
    """DNS presence alone must never choose the policy view."""
    result = _combined_result(tmp_path)
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.scope == "delivery"
    assert score.rating
    text = _assessment(result)
    assert f"QuScore {score.score} ({score.rating.value}) · Email delivery" in text
    assert f"SMTP TLS points {score.smtp_tls_points}" in text
    assert f"DKIM coverage points {score.dkim_points}" in text
    assert "No saved delivery" not in text
