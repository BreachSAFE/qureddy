# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Decode bundle objects without discarding duplicate fields or numeric types."""

from __future__ import annotations

import json
from typing import Any

from qureddy.scanners.common.receipts import decode_receipt


def read_object(text: str | bytes, source: str) -> dict[str, Any]:
    """Identify the affected artifact without echoing scan contents."""
    try:
        return decode_receipt(text.encode("utf-8") if isinstance(text, str) else text)
    except ValueError as exc:
        raise ValueError(f"{source}: {exc}") from exc


def same_json(left: object, right: object) -> bool:
    """Compare JSON values independently of key order, keeping true, 1 and 1.0 distinct."""
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False
    )
