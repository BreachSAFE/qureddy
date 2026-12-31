# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Native summary → expected grades by scope → visible Rich4 assessment and delivery rows."""

from __future__ import annotations

import re
from typing import Any

from qureddy.core.dns_score import DNS_POLICY
from qureddy.core.rules import rule_text
from qureddy.output.rich4.index import short_identifier

# Check visible scope independently of the renderer.
_SCOPES = {
    "session": "TLS session",
    "tls_probe": "Alternate TLS probe",
    "tls_offer": "TLS offer",
    "dns": "DNS policy",
    "certificate": "Certificate",
    "offered": "SSH offers",
    "ike_exposure": "IKE exposure",
    "delivery": "Email delivery",
    "message": "Email message",
    "transport": "SMTP transport",
    "provider": "Provider report",
    "policy": "Email policy",
}
_DELIVERIES = "Delivery QuScores"
_GRADE_LABELS = {"QuScore", "Policy QuScore"}
_SCORE_ROW = re.compile(r"^ *(?:Policy +)?QuScore\b", re.MULTILINE | re.IGNORECASE)


def _grade(score: dict[str, Any] | None, reason: str | None = None) -> str:
    """Preserve a provisional number without supplying a letter or assigning a zero."""
    if score is None:
        return f"— {reason}" if reason else "—"
    if not isinstance(score, dict):
        raise ValueError("Rich QuScore needs a canonical assessment")
    scope = score.get("scope")
    if not isinstance(scope, str) or scope not in _SCOPES:
        raise ValueError("Rich QuScore has an unknown scope")
    label = _SCOPES[scope]
    if (number := score.get("score")) is None:
        return _ungraded(score, scope, label)
    rating = score.get("rating") or "provisional"
    if scope == "policy":
        label += " only"
    return f"{number} ({rating})" + (f" · {label}" if label else "")


def _ungraded(score: dict[str, Any], scope: str, label: str) -> str:
    """The DNS scope label carries no letter while any control is unresolved."""
    state = str(score.get("status", "unrated")).title()
    if scope in {"dns", "policy"}:
        return f"{label} · ungraded"
    return f"{state} · {label}"


def _score_rows(rich: str, title: str, *, extra: tuple[str, ...] = ()) -> dict[str, list[str]]:
    """Only count first-column labels. A grade in another panel cannot supply a missing row."""
    pattern = rf"^ *{re.escape(title)} *\n(?: *\n)*( *Field +)Value *\n *─+ *\n"
    headers = list(re.finditer(pattern, rich, re.MULTILINE))
    if len(headers) != 1:
        raise ValueError(f"Rich QuScore needs one {title} table")
    header = headers[0]
    column = len(header[1])
    fields = _GRADE_LABELS | {"Purpose", *extra}
    rows: dict[str, list[str]] = {}
    active = ""
    for line in rich[header.end() :].splitlines():
        if not line.strip():
            break
        if label := line[:column].strip():
            active = label
            if title == _DELIVERIES or label in fields:
                if label in rows:
                    raise ValueError(f"Rich duplicate {label} row")
                rows[label] = []
        if active in rows:
            rows[active].append(line[column:].strip())
    if title != _DELIVERIES and len(_SCORE_ROW.findall(rich)) != len(rows.keys() & _GRADE_LABELS):
        raise ValueError("Rich unexpected or malformed QuScore row")
    return rows


def _match_rows(rows: dict[str, list[str]], expected: dict[str, str]) -> None:
    """Match visible values within their own rows, independent of table order."""
    if rows.keys() != expected.keys():
        raise ValueError(
            "Rich missing or unexpected QuScore row"
            if "QuScore" in expected
            else "Rich missing or unexpected assessment row"
        )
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


def _delivery_grade(score: dict[str, Any]) -> str:
    """Use the canonical status to check the renderer's treatment of missing letters."""
    number, scope, status = score["score"], score["scope"], score["status"]
    if status == "provisional":
        return f"{number} (provisional) · {scope}"
    grade = "No numeric grade" if number is None else f"{number} ({score['rating']})"
    return f"{grade} · {scope} · {status}"


def _dns_rows(score: dict[str, Any]) -> dict[str, str]:
    """Check policy, credit and operator guidance against the saved assessment."""
    rows = {
        "DNS policy": score["headline"],
        "Direct publication": score["publication"],
        "Coverage": score["coverage"],
        "Details": score["detail"],
    }
    if score.get("remediation"):
        rows["Action"] = score["remediation"]
    if (maximum := score.get("completion_max")) is not None:
        rows[rule_text(DNS_POLICY, "progress_label")] = rule_text(
            DNS_POLICY, "provisional", score=str(score["score"]), maximum=str(maximum)
        )
    return rows


def _ike_rows(summary: dict[str, Any]) -> dict[str, str]:
    """Match the IKE grade, scope, outcome and next step to one scan."""
    view = summary["interpretation"]
    return {
        "QuScore": _grade(summary["quscore"]),
        "IKE result": view["headline"],
        "Scope": summary["quscore_reason"],
        "Response": view["display"]["evaluation"]["summary"],
        "Recommendation": view["recommended_action"],
    }


def validate_rich_scores(rich: str, summary: dict[str, Any]) -> None:
    """Require every primary, companion and delivery value exactly once, including no-grade rows."""
    score = summary.get("quscore")
    expected = (
        _ike_rows(summary)
        if score and score.get("scope") == "ike_exposure"
        else {"QuScore": _grade(score, summary.get("quscore_reason"))}
    )
    if score and score.get("scope") == "certificate":
        expected["Purpose"] = score["purpose"]
    if (policy := summary.get("policy_score")) is not None:
        expected["Policy QuScore"] = _grade(policy)
    title = "Assessment"
    extra: set[str] = set()
    if score and score.get("scope") == "dns":
        title = rule_text(DNS_POLICY, "assessment")
        expected.update(_dns_rows(score))
        # Reject invented grades or advice even when the canonical row is absent.
        extra.update(("Quantum readiness", "Action", rule_text(DNS_POLICY, "progress_label")))
    if score and score["scope"] in {"session", "tls_probe", "tls_offer"}:
        grades = re.findall(r"^│ +● +(.+?) +QuScore™ +│$", rich, re.MULTILINE)
        if grades != [expected["QuScore"]] or _SCORE_ROW.search(rich):
            raise ValueError("Rich TLS assessment differs from scan.json")
        label = "Total" if score.get("rating") else "Subtotal"
        totals = re.findall(r"^ +(Total|Subtotal) +(\d+) *$", rich, re.MULTILINE)
        if totals != [(label, str(score["score"]))]:
            raise ValueError("Rich TLS breakdown differs from scan.json")
    else:
        _match_rows(_score_rows(rich, title, extra=tuple(extra | expected.keys())), expected)
    deliveries = summary.get("delivery_scores", {})
    if not deliveries:
        if re.search(rf"^ *{_DELIVERIES} *$", rich, re.MULTILINE):
            raise ValueError("Rich unexpected Delivery QuScores table")
        return
    batch = {short_identifier(key): _delivery_grade(row) for key, row in deliveries.items()}
    if len(batch) != len(deliveries):
        raise ValueError("Rich ambiguous delivery identifiers")
    _match_rows(_score_rows(rich, _DELIVERIES), batch)
