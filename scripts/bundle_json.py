# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Decode bundle objects without discarding duplicate fields or numeric types."""

from __future__ import annotations

import json
from typing import Any

from qureddy.core.models import ScanResult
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


def validated_scan(canonical: dict[str, Any]) -> ScanResult:
    """Reject drift in computed fields as well as unknown input before replay."""
    try:
        result = ScanResult.model_validate(canonical)
    except AttributeError, TypeError, ValueError:
        raise ValueError("scan.json: invalid ScanResult") from None
    if result.schema_version != "qureddy.scan.v1" or not same_json(
        canonical, result.model_dump(mode="json")
    ):
        raise ValueError("scan.json: document differs from its canonical ScanResult")
    return result
