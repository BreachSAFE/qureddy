# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Native summary → expected grades by scope → visible Rich4 Assessment rows."""

from __future__ import annotations

import re
from typing import Any

# Independent of the renderer. TLS and certificate grades have no inline scope.
_SCOPES = {
    "endpoint": "",
    "certificate": "",
    "offered": "SSH offers",
    "delivery": "Email delivery",
    "message": "Email message",
    "transport": "SMTP transport",
    "provider": "Provider report",
    "policy": "Email policy",
}
_HEADER = re.compile(r"^ *Assessment *\n(?: *\n)*( *Field +)Value *\n *─+ *\n", re.MULTILINE)
_SCORE_ROW = re.compile(r"^ *(?:Policy +)?QuScore\b", re.MULTILINE | re.IGNORECASE)


def _grade(score: dict[str, Any] | None, reason: str | None = None) -> str:
    """Preserve a provisional number without supplying a letter or assigning a zero."""
    if score is None:
        return f"— {reason}" if reason else "—"
    if not isinstance(score, dict):
        raise ValueError("Rich QuScore needs a canonical assessment")
    scope = score.get("scope", "endpoint")
    if not isinstance(scope, str) or scope not in _SCOPES:
        raise ValueError("Rich QuScore has an unknown scope")
    label = _SCOPES[scope]
    if (number := score.get("score")) is None:
        state = str(score.get("status", "unrated")).title()
        if scope == "policy":
            return f"{label} · {state} cryptographic evidence"
        return f"{state} · {label}"
    rating = score.get("rating") or "provisional"
    return f"{number} ({rating})" + (f" · {label}" if label else "")


def _score_rows(rich: str) -> dict[str, list[str]]:
    """Only count first-column labels. A grade in another panel cannot supply a missing row."""
    headers = list(_HEADER.finditer(rich))
    if len(headers) != 1:
        raise ValueError("Rich QuScore needs one Assessment table")
    header = headers[0]
    column = len(header[1])
    rows: dict[str, list[str]] = {}
    active = ""
    for line in rich[header.end() :].splitlines():
        if not line.strip():
            break
        if label := line[:column].strip():
            active = label
            if label in {"QuScore", "Policy QuScore"}:
                if label in rows:
                    raise ValueError(f"Rich duplicate {label} row")
                rows[label] = []
        if active in rows:
            rows[active].append(line[column:].strip())
    if len(_SCORE_ROW.findall(rich)) != len(rows):
        raise ValueError("Rich unexpected or malformed QuScore row")
    return rows


def validate_rich_scores(rich: str, summary: dict[str, Any]) -> None:
    """Require every primary and companion value exactly once, including no-grade rows."""
    expected = {"QuScore": _grade(summary.get("quscore"), summary.get("quscore_reason"))}
    if (policy := summary.get("policy_score")) is not None:
        expected["Policy QuScore"] = _grade(policy)
    rows = _score_rows(rich)
    if rows.keys() != expected.keys():
        raise ValueError("Rich missing or unexpected QuScore row")
    for label, value in expected.items():
        remaining = value
        # Rich folds long words as well as wrapping at spaces. Permit only line breaks
        # between consecutive pieces of the exact expected value.
        for piece in rows[label]:
            if not piece or not remaining.startswith(piece):
                raise ValueError(f"Rich {label} differs from scan.json")
            remaining = remaining[len(piece) :].lstrip()
        if remaining:
            raise ValueError(f"Rich {label} is incomplete")
