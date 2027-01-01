# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Keep the catalog's IKE Vendor ID rows unambiguous.

A payload body is named by the catalog value it starts with. When one value is
a prefix of another, a single body starts with both, and the name would depend
on array order. A prefix-free set gives every body at most one name.
"""

from __future__ import annotations

from collections import Counter
from itertools import pairwise
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.crypto_catalog.models import VendorId


def _repeated_id(rows: Sequence[VendorId]) -> str | None:
    """Return an identifier two rows share."""
    counts = Counter(row.id for row in rows)
    return next((key for key, count in counts.items() if count > 1), None)


def _prefix_pair(rows: Sequence[VendorId]) -> tuple[VendorId, VendorId] | None:
    """Return two rows where one value is a prefix of the other, equal values included.

    In sorted order a value that prefixes any other also prefixes its successor,
    so comparing neighbours covers every pair.
    """
    ordered = sorted(rows, key=lambda row: row.value)
    return next(
        (pair for pair in pairwise(ordered) if pair[1].value.startswith(pair[0].value)), None
    )


def vendor_id_conflict(rows: Sequence[VendorId]) -> str | None:
    """Describe the first conflict, or return None for a usable set."""
    if repeated := _repeated_id(rows):
        return f"duplicate_vendor_id: {repeated!r} names two rows"
    if pair := _prefix_pair(rows):
        return f"ambiguous_vendor_id_value: {pair[0].id!r} is a prefix of {pair[1].id!r}"
    return None
