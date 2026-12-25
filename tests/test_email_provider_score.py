# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Synthetic Postmaster observations → provider factor, independent of delivery evidence.

No account export is needed. The saved delivery fixture has no provider measurements.
"""

from __future__ import annotations

import pytest

from qureddy.core.email_provider import PostmasterReport
from qureddy.core.email_provider_score import provider_factors
from qureddy.core.models import Evidence, FailureCategory, ObservationType
from qureddy.core.quscore_factors import ScoreCategory

_DOMAIN = "news.qureddy.test"
_DAY = "2026-12-20"


def _report(identifier: str, **data: object) -> Evidence:
    return Evidence(
        id=identifier,
        asset_id="qr-asset-email-news",
        evidence_type="email.postmaster",
        protocol="email",
        observation_type=ObservationType.OBSERVED,
        source="Imported Postmaster v2 report",
        email=PostmasterReport.model_validate({"domain": _DOMAIN, **data}),
    )


def _tls(rate: float, direction: str = "inbound", day: str = _DAY) -> dict[str, object]:
    return {
        "day": day,
        "kind": "TLS_ENCRYPTION_RATE",
        "filter": f'traffic_direction = "{direction}"',
        "rate": rate,
    }


@pytest.mark.parametrize(
    ("rate", "points", "percent"),
    [(0.0, 0, "0%"), (0.000003, 0, "0.0003%"), (0.555, 305, "55.5%"), (1.0, 550, "100%")],
)
def test_daily_provider_factor_carries_the_measured_scope(
    rate: float, points: int, percent: str
) -> None:
    """A measured zero yields one attributable factor, unlike an absent response."""
    item = _report("qr-ev-1", daily=[_tls(rate)])
    (factor,) = provider_factors((item,))
    assert factor.category is ScoreCategory.PROVIDER
    assert factor.source == item.id
    assert factor.points == points
    for label in (_DOMAIN, _DAY, "inbound", percent, "Postmaster"):
        assert label in factor.factor


@pytest.mark.parametrize(
    "data",
    [
        {"daily": []},
        {"daily_error": 503},
        {"compliance_error": 403},
        {"parent_only": "qureddy.test"},
        {"compliance": {"ENCRYPTION": "STATE_UNSPECIFIED"}},
        {"compliance": {"DKIM": "COMPLIANT"}},
        {"daily": [{"kind": "SPAM_RATE", "day": _DAY, "filter": "", "rate": 0.0}]},
        {
            "daily": [
                {
                    "kind": "AUTH_SUCCESS_RATE",
                    "day": _DAY,
                    "filter": 'auth_type="dkim"',
                    "rate": 1.0,
                }
            ]
        },
    ],
)
def test_no_encryption_observation_is_not_a_zero(data: dict[str, object]) -> None:
    assert provider_factors((_report("qr-ev-1", **data),)) == []


@pytest.mark.parametrize(
    "changes",
    [
        {"observation_type": ObservationType.INFERRED},
        {"failure_category": FailureCategory.TARGET_SCAN_FAILED},
        {"protocol": "tls"},
        {"evidence_type": "email.delivery"},
        {"email": None},
    ],
)
def test_only_observed_provider_evidence_qualifies(changes: dict[str, object]) -> None:
    item = _report("qr-ev-1", daily=[_tls(1.0)])
    assert provider_factors((item.model_copy(update=changes),)) == []


def test_lowest_rate_wins_before_rounding_with_stable_ties() -> None:
    """Keep one daily observation even when the score rounds to the same points."""
    days = [_tls(0.5, "outbound"), _tls(0.5, day="2026-12-21"), _tls(0.9)]
    first = _report("qr-ev-b", daily=days)
    higher = _report("qr-ev-a", daily=[_tls(0.501)])
    tied = _report("qr-ev-c", daily=[_tls(0.5)])
    (factor,) = provider_factors((higher, first, tied, first))
    assert factor.source == first.id
    assert factor.points == 275
    assert "outbound" in factor.factor
    assert _DAY in factor.factor
    reversed_days = _report(first.id, daily=days[::-1])
    assert provider_factors((tied, reversed_days, higher)) == [factor]


def test_returned_daily_rows_survive_incomplete_coverage() -> None:
    """Parent-only compliance and a failed next page do not erase the child's rate."""
    item = _report(
        "qr-ev-1", parent_only="qureddy.test", daily=[_tls(0.8)], partial=True, daily_error=503
    )
    (factor,) = provider_factors((item,))
    assert factor.points == 440
    assert _DOMAIN in factor.factor
    assert "partial" in factor.factor
    assert "503" in factor.factor


def test_missing_dates_do_not_reduce_the_reported_rate() -> None:
    definition = {"kind": "TLS_ENCRYPTION_RATE", "filter": 'traffic_direction="inbound"'}
    request = {"dates": [_DAY, "2026-12-21"], "metrics": {"encrypted": definition}}
    item = _report("qr-ev-1", daily=[_tls(0.8)], query=request)
    (factor,) = provider_factors((item,))
    assert factor.points == 440
    assert "missing measurements 1" in factor.factor
    assert provider_factors((_report("qr-ev-2", daily=[], query=request),)) == []


@pytest.mark.parametrize(("state", "points"), [("COMPLIANT", 100), ("NEEDS_WORK", 0)])
def test_encryption_compliance_is_limited_and_never_implies_a_rate(state: str, points: int) -> None:
    item = _report("qr-ev-1", compliance={"ENCRYPTION": state})
    (factor,) = provider_factors((item,))
    assert factor.category is ScoreCategory.PROVIDER
    assert factor.source == item.id
    assert factor.points == points
    assert state in factor.factor
    assert "compliance only" in factor.factor
    assert "%" not in factor.factor


def test_measured_rates_replace_compliance_without_combining_credit() -> None:
    flagged = _report("qr-ev-c", compliance={"ENCRYPTION": "NEEDS_WORK"})
    passed = _report("qr-ev-a", compliance={"ENCRYPTION": "COMPLIANT"})
    tied = _report("qr-ev-b", compliance={"ENCRYPTION": "NEEDS_WORK"})
    measured = _report("qr-ev-d", daily=[_tls(0.5)], compliance={"ENCRYPTION": "COMPLIANT"})
    (limited,) = provider_factors((flagged, passed, tied))
    assert limited.source == tied.id
    (factor,) = provider_factors((passed, flagged, measured))
    assert factor.source == measured.id
    assert factor.points == 275
