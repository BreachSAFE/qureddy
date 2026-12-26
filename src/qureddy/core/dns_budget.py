# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Fixed publication weights shared with email and the standalone DNS budget (#1724).

The DNS inventory importer has no authenticated policy decisions. Only a complete
set of independently assessed controls can qualify for this standalone calculation.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Final

from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN

if TYPE_CHECKING:
    from collections.abc import Mapping

DNS_METHOD: Final = "dns-policy-v1"
MAX_POINTS = MappingProxyType(
    {
        "spf": 100,
        "dmarc": 150,
        "mta_sts": 25,
        "tls_rpt": 50,
        "dane": 125,
        "caa": 50,
        "dnssec": 100,
    }
)


DMARC_POINTS = MappingProxyType({"none": 0, "quarantine": 100, "reject": MAX_POINTS["dmarc"]})


def _measured_units(points: Mapping[str, int | None]) -> int | None:
    """Validate every supplied contribution, including those in incomplete results."""
    if points.keys() - MAX_POINTS.keys():
        raise ValueError("control outside the DNS policy budget")
    total = 0
    for control, value in points.items():
        if value is None:
            continue
        if type(value) is not int or not 0 <= value <= MAX_POINTS[control]:
            raise ValueError("invalid DNS policy contribution")
        total += value
    if points.keys() != MAX_POINTS.keys() or None in points.values():
        return None
    return total


def dns_policy_score(points: Mapping[str, int | None]) -> int | None:
    """Normalize once. Omission, non-applicability and uncertainty cannot create a grade."""
    total = _measured_units(points)
    if total is None:
        return None
    budget = sum(MAX_POINTS.values())
    scaled = total * (QUSCORE_MAX - QUSCORE_MIN)
    return QUSCORE_MIN + (scaled + budget // 2) // budget
