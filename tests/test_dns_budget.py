# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Standalone policy budget. Exercise the arithmetic without grading a DNS inventory."""

from __future__ import annotations

import pytest

from qureddy.core.dns_budget import MAX_POINTS, dns_policy_score
from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN


@pytest.mark.parametrize("control", MAX_POINTS)
def test_each_component_changes_both_ends_of_the_scale(control: str) -> None:
    full = dict(MAX_POINTS)
    empty = dict.fromkeys(full, 0)
    assert sum(full.values()) == 600
    assert dns_policy_score(full) == QUSCORE_MAX
    assert dns_policy_score(empty) == QUSCORE_MIN
    full[control] = 0
    empty[control] = MAX_POINTS[control]
    for profile in (full, empty):
        score = dns_policy_score(profile)
        assert score is not None
        assert QUSCORE_MIN < score < QUSCORE_MAX
        assert dns_policy_score(dict(reversed(profile.items()))) == score


def test_partial_coverage_uses_the_full_budget() -> None:
    partial = dict(MAX_POINTS)
    partial.pop("dane")
    assert dns_policy_score(partial) == 735
    assert dns_policy_score({**partial, "dane": None}) == 735
    assert dns_policy_score({"spf": None}) is None
    assert dns_policy_score({"spf": 0}) == 300
    assert dns_policy_score({}) is None


def test_do_not_clamp_or_allow_unbudgeted_points() -> None:
    assert dns_policy_score({**MAX_POINTS, "caa": 0}) == 804
    for control, points in (("spf", 101), ("bimi", 25), ("dnssec", -1)):
        with pytest.raises(ValueError, match="DNS policy"):
            dns_policy_score({**MAX_POINTS, control: points})
