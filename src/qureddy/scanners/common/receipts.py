# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Decode bounded JSON receipts before any protocol-specific interpretation."""

from __future__ import annotations

import json


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous fields at every depth before a later value can replace evidence."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def decode_receipt(raw: bytes) -> dict[str, object]:
    """Reject malformed input without exposing the supplied names or record contents."""
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except RecursionError:
        raise ValueError("excessive receipt nesting") from None
    except UnicodeError, json.JSONDecodeError:
        raise ValueError("expected a UTF-8 JSON receipt") from None
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data
