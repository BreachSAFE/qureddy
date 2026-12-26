# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Reported factors → raw total, applicable ceiling and grade → evidence attribution.

Use the public point scale and letter bands. Never rebuild a ScanResult or invoke a
scanner to manufacture the expected answer for the same measurements.
"""

from __future__ import annotations

from typing import Any

from scripts.validate_score_attribution import validate_score_attribution

from qureddy.core._quscore_evidence import EligibilityGap
from qureddy.core._quscore_tables import CERTIFICATE_POINTS
from qureddy.core.email_score import MESSAGE_MAX
from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    RATING_A_PLUS_MIN,
    RATING_C_MIN,
    rating_from_score,
)
from qureddy.core.quscore_factors import ScoreCategory

type _Row = dict[str, Any]
_METHODS = {
    "tls": {"endpoint": "quscore-v1"},
    "cert": {"certificate": "certificate-v1"},
    "ssh": {"offered": "ssh-offers-v1"},
    "email": {
        "policy": "email-policy-v3",
        "message": "email-v2",
        "transport": "email-v2",
        "delivery": "email-v2",
        "provider": "email-v2",
    },
}
_MESSAGE = {"signature", "dkim", "declaration"}
_POINTS = {
    "pq_kex": "pq_kex_points",
    "protocol": "protocol_points",
    "cipher": "cipher_points",
    "certificate": "certificate_points",
    "legacy_clean": "clean_legacy_bonus",
}


def _valid_factor(row: object) -> bool:
    return (
        isinstance(row, dict)
        and isinstance(row.get("category"), str)
        and row["category"] in ScoreCategory
        and isinstance(row.get("factor"), str)
        and bool(row["factor"].strip())
        and type(row.get("points")) is int
    )


def _endpoint_ceiling(score: _Row) -> int:
    """Penalties are booked separately from positive cipher and protocol points."""
    totals = dict.fromkeys([*_POINTS.values(), "legacy_penalty"], 0)
    ceiling = QUSCORE_MAX
    for factor in score["factors"]:
        category, points = factor["category"], factor["points"]
        if category not in _POINTS:
            raise ValueError("scan.json: unexpected endpoint factor")
        if category == "protocol" and points == 0 and factor["factor"] in EligibilityGap:
            ceiling = RATING_A_PLUS_MIN - 1
        penalty = category in {"cipher", "protocol"} and points < 0
        totals["legacy_penalty" if penalty else _POINTS[category]] += points
    for field, expected in totals.items():
        if type(score.get(field)) is not int or score[field] != expected:
            raise ValueError(f"scan.json: {field} disagrees with factors")
    return ceiling


def _ceiling(scanner: str, score: _Row) -> int:
    if scanner == "email":
        if score["scope"] in {"transport", "delivery"} and score.get("peer_validation") == "fail":
            return RATING_C_MIN - 1
        return RATING_A_PLUS_MIN - 1
    return QUSCORE_MAX if scanner == "ssh" else _endpoint_ceiling(score)


def _raw_total(score: _Row) -> int | None:
    """Only message evidence uses a normalized subtotal. Zero points are measurable."""
    factors = score["factors"]
    if score.get("scope") == "message":
        points = [f["points"] for f in factors if f["category"] in _MESSAGE]
        if not points:
            return None
        if not 0 <= sum(points) <= MESSAGE_MAX:
            raise ValueError("scan.json: message points outside published range")
        return QUSCORE_MIN + round((QUSCORE_MAX - QUSCORE_MIN) * sum(points) / MESSAGE_MAX)
    if not factors and score["method"].startswith("email-"):
        return None
    return QUSCORE_MIN + sum(f["points"] for f in factors)


def _check_totals(scanner: str, score: _Row) -> None:
    if not {"raw_score", "score", "rating"} <= score.keys():
        raise ValueError("scan.json: missing raw_score, score or rating")
    raw = _raw_total(score)
    if raw is None:
        if any(score[field] is not None for field in ("score", "rating", "raw_score")):
            raise ValueError("scan.json: numeric grade without measured factors")
        return
    if type(score["raw_score"]) is not int or score["raw_score"] != raw:
        raise ValueError("scan.json: raw_score differs from factor total")
    bounded = max(QUSCORE_MIN, min(_ceiling(scanner, score), raw))
    if type(score["score"]) is not int or score["score"] != bounded:
        raise ValueError("scan.json: QuScore differs from bounded factor total")
    provisional = score.get("status") == "provisional"
    if provisional and (score.get("scope") != "policy" or not score.get("policy_gaps")):
        raise ValueError("scan.json: provisional grade requires unresolved policy checks")
    if score["rating"] != (None if provisional else rating_from_score(bounded)):
        raise ValueError("scan.json: rating disagrees with score or provisional status")


def _certificate_totals(score: _Row) -> None:
    """Offline issuer points have a separate scale and cannot imply an endpoint grade."""
    required = {
        "method",
        "scope",
        "status",
        "certificate_algorithm",
        "certificate_points",
        "certificate_max",
        "factors",
        "raw_score",
        "score",
        "rating",
    }
    if score.keys() != required or any(
        score[k] is not None for k in ("raw_score", "score", "rating")
    ):
        raise ValueError("scan.json: expected only certificate fields and no endpoint grade")
    maximum = score["certificate_max"]
    points = score["certificate_points"]
    if type(maximum) is not int or maximum != max(CERTIFICATE_POINTS.values()):
        raise ValueError("scan.json: incorrect certificate point scale")
    if points is not None and (type(points) is not int or not 0 <= points <= maximum):
        raise ValueError("scan.json: invalid certificate points")
    if score["status"] != ("insufficient" if points is None else "limited"):
        raise ValueError("scan.json: certificate assessment status disagrees with points")


def _check_score(scanner: str, score: object) -> None:
    if not isinstance(score, dict):
        raise ValueError("scan.json: expected an assessment object")
    scope = score.get("scope", "endpoint")
    methods = _METHODS.get(scanner, {})
    if not isinstance(scope, str) or scope not in methods or score.get("method") != methods[scope]:
        raise ValueError("scan.json: incompatible scanner, method or scope")
    if scanner == "email" and score.get("status") not in (
        "adverse",
        "limited",
        "insufficient",
        "provisional",
    ):
        raise ValueError("scan.json: invalid email assessment status")
    if not isinstance(score.get("factors"), list) or not all(map(_valid_factor, score["factors"])):
        raise ValueError("scan.json: invalid QuScore factors")
    if scanner == "cert":
        _certificate_totals(score)
    else:
        _check_totals(scanner, score)


def _requires_assessment(canonical: _Row) -> bool:
    """Certificate and email reports carry an assessment even without an endpoint grade."""
    scanner = canonical["scan"]["scanner_name"]
    if scanner in ("cert", "email"):
        return True
    if scanner != "tls" or not canonical["summary"].get("interpretation"):
        return False
    return any(
        isinstance(row, dict)
        and row.get("failure_category") is None
        and row.get("observation_type") in ("negotiated", "offered")
        and row.get("protocol_version")
        and row.get("cipher_suite")
        for row in canonical.get("evidence", [])
    )


def validate_scores(canonical: _Row) -> None:
    """Check all published assessments and preserve a legitimately unscored report."""
    summary = canonical["summary"]
    scanner = canonical["scan"]["scanner_name"]
    reason = summary.get("quscore_reason")
    if "quscore_reason" in summary and (not isinstance(reason, str) or not reason.strip()):
        raise ValueError("scan.json: invalid QuScore reason")
    if scanner == "cert" and not reason:
        raise ValueError("scan.json: missing certificate assessment limitation")
    if {"policy_score", "delivery_scores"} & summary.keys() and (
        scanner != "email" or "quscore" not in summary
    ):
        raise ValueError("scan.json: secondary assessments require an email assessment")
    if "quscore" not in summary:
        if _requires_assessment(canonical):
            raise ValueError("scan.json: missing primary assessment")
        return
    _check_score(scanner, summary["quscore"])
    if "policy_score" in summary:
        _check_score(scanner, summary["policy_score"])
        if summary["policy_score"]["scope"] != "policy":
            raise ValueError("scan.json: policy_score has the wrong scope")
    if "delivery_scores" in summary:
        deliveries = summary["delivery_scores"]
        if not isinstance(deliveries, dict) or not deliveries or not all(deliveries):
            raise ValueError("scan.json: invalid delivery_scores")
        for score in deliveries.values():
            _check_score(scanner, score)
    validate_score_attribution(canonical)


def validate_markdown_scores(text: str, summary: _Row) -> None:
    """Match entire grade lines. Prefixes, duplicates and invented grades must fail."""
    fields = {"scope", "method", "score", "raw_score", "rating", "status"}
    if summary.get("quscore", {}).get("scope") == "certificate":
        fields.update(("certificate_algorithm", "certificate_points", "certificate_max"))
    assessments: dict[str, _Row] = {
        key: summary[key] for key in ("quscore", "policy_score") if key in summary
    }
    for ref, grade in summary.get("delivery_scores", {}).items():
        assessments[f"delivery_scores.{ref}"] = grade
    expected = [
        f"- {key}.{field}: {value if value is not None else 'null'}"
        for key, grade in assessments.items()
        for field, value in grade.items()
        if field in fields
    ]
    lines = [
        line
        for line in text.splitlines()
        if line.startswith(("- quscore.", "- policy_score.", "- delivery_scores."))
        and line.partition(":")[0].rsplit(".", 1)[-1] in fields
    ]
    if sorted(lines) != sorted(expected):
        raise ValueError("scan.md: assessment differs from scan.json")
