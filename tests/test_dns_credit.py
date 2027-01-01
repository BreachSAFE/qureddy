# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The report separates earned units from coverage without creating score factors."""

from __future__ import annotations

from pathlib import Path

from qureddy.core.dns_budget import DMARC_POINTS
from qureddy.core.dns_score import DNSScore
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor
from qureddy.scanners.dns.report import import_dns


def _score() -> DNSScore:
    score = import_dns(Path(__file__).parent / "fixtures/dns/snapshot.json").summary.quscore
    assert isinstance(score, DNSScore)
    return score


def test_unmeasured_dane_is_inapplicable_only_for_null_mx() -> None:
    """A null MX leaves no mail destination to check."""
    score = _score()
    assert score.credit_label("dane") == "Unresolved"
    null = score.model_copy(update={"outcome": "null_mx"})
    assert null.credit_label("dane") == null.control_label("dane") == "Not applicable"
    assert null.credit_label("dnssec") == "Unresolved"
    assert null.score == score.score
    assert null.coverage == score.coverage
    assert null.completion_max is None


def test_measured_credit_uses_the_control_budget() -> None:
    """Quarantine has a positive contribution below the DMARC maximum."""
    score = _score()
    for policy, label in (
        ("none", "No credit"),
        ("quarantine", "Partial credit"),
        ("reject", "Full credit"),
    ):
        row = ScoreFactor(category=ScoreCategory.DMARC, factor=policy, points=DMARC_POINTS[policy])
        check = score.model_copy(update={"factors": [row]})
        assert check.credit_label("dmarc") == label
        assert check.coverage == "1/7 controls assessed"
