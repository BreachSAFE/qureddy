# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Reported factors → raw total, applicable ceiling and grade → evidence attribution.

Use the public point scale and letter bands. Never rebuild a ScanResult or invoke a
scanner to manufacture the expected answer for the same measurements.
"""

from __future__ import annotations

from typing import Any

from scripts.bundle_json import same_json
from scripts.validate_score_attribution import validate_score_attribution

from qureddy.core._quscore_evidence import EligibilityGap
from qureddy.core.dns_budget import dns_policy_score
from qureddy.core.email_score import MESSAGE_MAX
from qureddy.core.models import ScanSummary
from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    RATING_A_PLUS_MIN,
    RATING_C_MIN,
    rating_from_score,
)
from qureddy.core.quscore_factors import ScoreCategory
from qureddy.core.score_policy import SCORE_METHODS

type _Row = dict[str, Any]
_MESSAGE = {"signature", "dkim", "declaration"}
# Independent bounds for the four certificate-v2 measurements (#1957).
_CERTIFICATE_MAXIMA = {
    "subject_key": 200,
    "issuer_signature": 150,
    "key_usage": 100,
    "validity": 100,
}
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


def _certificate_ceiling(score: _Row) -> int:
    """Only measured certificate properties can contribute to the 550-point budget."""
    status = score.get("status")
    if status not in ("assessed", "limited", "adverse", "insufficient"):
        raise ValueError("scan.json: invalid certificate assessment status")
    remaining = _CERTIFICATE_MAXIMA.copy()
    for factor in score["factors"]:
        maximum = remaining.pop(factor["category"], None)
        if maximum is None or not 0 <= factor["points"] <= maximum:
            raise ValueError("scan.json: invalid or repeated certificate factor")
    if bool(remaining) != (status == "insufficient"):
        raise ValueError("scan.json: certificate status disagrees with measured factors")
    ceiling = score.get("ceiling")
    if type(ceiling) is not int or not QUSCORE_MIN <= ceiling <= QUSCORE_MAX:
        raise ValueError("scan.json: invalid certificate grade ceiling")
    return ceiling


def _ceiling(scanner: str, score: _Row) -> int:
    if scanner == "cert":
        return _certificate_ceiling(score)
    if scanner == "email":
        if score["scope"] in {"transport", "delivery"} and score.get("peer_validation") == "fail":
            return RATING_C_MIN - 1
        return RATING_A_PLUS_MIN - 1
    return QUSCORE_MAX if scanner in ("ssh", "dns") else _endpoint_ceiling(score)


def _raw_total(score: _Row) -> int | None:
    """Normalize DNS and message budgets. A measured zero differs from missing evidence."""
    factors = score["factors"]
    if score.get("scope") == "dns":
        controls = {factor["category"]: factor["points"] for factor in factors}
        if len(controls) != len(factors):
            raise ValueError("scan.json: repeated DNS control")
        return dns_policy_score(controls)
    if score.get("scope") == "message":
        points = [f["points"] for f in factors if f["category"] in _MESSAGE]
        if not points:
            return None
        if not 0 <= sum(points) <= MESSAGE_MAX:
            raise ValueError("scan.json: message points outside published range")
        return QUSCORE_MIN + round((QUSCORE_MAX - QUSCORE_MIN) * sum(points) / MESSAGE_MAX)
    if score.get("scope") == "certificate" and score["status"] == "insufficient":
        return None
    if not factors and score["method"].startswith("email-"):
        return None
    return QUSCORE_MIN + sum(f["points"] for f in factors)


def _check_totals(scanner: str, score: _Row) -> None:
    if not {"raw_score", "score", "rating"} <= score.keys():
        raise ValueError("scan.json: missing raw_score, score or rating")
    # An incomplete assessment can still retain individual measured factors.
    ceiling = _ceiling(scanner, score)
    raw = _raw_total(score)
    if raw is None:
        if any(score[field] is not None for field in ("score", "rating", "raw_score")):
            raise ValueError("scan.json: numeric grade without sufficient evidence")
        return
    if type(score["raw_score"]) is not int or score["raw_score"] != raw:
        raise ValueError("scan.json: raw_score differs from factor total")
    bounded = max(QUSCORE_MIN, min(ceiling, raw))
    if type(score["score"]) is not int or score["score"] != bounded:
        raise ValueError("scan.json: QuScore differs from bounded factor total")
    provisional = score.get("status") == "provisional"
    if provisional and (score.get("scope") != "policy" or not score.get("policy_gaps")):
        raise ValueError("scan.json: provisional grade requires unresolved policy checks")
    if score["rating"] != (None if provisional else rating_from_score(bounded)):
        raise ValueError("scan.json: rating disagrees with score or provisional status")


def _check_score(scanner: str, score: object) -> None:
    if not isinstance(score, dict):
        raise ValueError("scan.json: expected an assessment object")
    scope = score.get("scope", "endpoint")
    methods = SCORE_METHODS.get(scanner, {})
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
    _check_totals(scanner, score)


def _requires_assessment(canonical: _Row) -> bool:
    """Require an assessment even when the collected evidence yields no numeric grade."""
    scanner = canonical["scan"]["scanner_name"]
    if scanner in ("cert", "dns", "email"):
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


def _attribution_lines(summary: _Row) -> list[str]:
    """Require each point value, role and source on the same indexed Markdown factor."""
    expected = [f"- quscore_reason: {summary['quscore_reason']}"]
    score = summary["quscore"]
    if score["scope"] == "dns":
        if not score["gaps"]:
            expected.append("- quscore.gaps: []")
        for index, gap in enumerate(score["gaps"]):
            expected.append(f"- quscore.gaps[{index}]: {gap}")
    factors = score["factors"]
    if not factors:
        expected.append("- quscore.factors: []")
    for index, factor in enumerate(factors):
        expected.extend(
            f"- quscore.factors[{index}].{name}: {value}" for name, value in factor.items()
        )
    return expected


def validate_markdown_scores(text: str, summary: _Row) -> None:
    """Match entire grade lines. Prefixes, duplicates and invented grades must fail."""
    fields = {"scope", "method", "score", "raw_score", "rating", "status"}
    scope = summary.get("quscore", {}).get("scope")
    attributed = scope in ("certificate", "dns")
    if scope == "certificate":
        fields.update(("purpose", "ceiling"))
    elif scope == "dns":
        fields.update(("units", "budget", "reason", "publication", "coverage", "readiness_scope"))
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
    if attributed:
        expected.extend(_attribution_lines(summary))
    lines = [
        line
        for line in text.splitlines()
        if line.startswith(
            ("- quscore.", "- quscore_reason:", "- policy_score.", "- delivery_scores.")
        )
        and (attributed or line.partition(":")[0].rsplit(".", 1)[-1] in fields)
    ]
    if sorted(lines) != sorted(expected):
        raise ValueError("scan.md: assessment differs from scan.json")


def validate_dns_sarif(runs: list[_Row], canonical: _Row) -> None:
    """A single SARIF run retains the full inventory and assessment even without findings."""
    props = runs[0].get("properties")
    if len(runs) != 1 or not isinstance(props, dict):
        raise ValueError("SARIF requires one DNS assessment")
    if not same_json(props.get("qureddy:dns_evidence"), canonical["evidence"]):
        raise ValueError("SARIF DNS evidence differs from scan.json")
    expected = ScanSummary.model_validate(canonical["summary"]).quscore_metadata()
    if not same_json(props.get("qureddy:assessment"), expected):
        raise ValueError("SARIF DNS assessment differs from scan.json")
    if props.get("qureddy:assessment.locator") != canonical["target"]["locator"]:
        raise ValueError("SARIF DNS assessment target differs from scan.json")
