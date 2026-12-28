# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Command → eligible evidence scope → versioned scoring method.

Collectors supply evidence. The scanner-specific evaluator awards points.
This boundary rejects a grade attached to the wrong scanner before export.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .certificate_score import score_certificate
from .dns_budget import DNS_METHOD
from .dns_score import score_dns
from .email_score import EmailScore, email_scores
from .quscore import QuScoreResult, ScoreCategory, calculate_quscore
from .ssh_score import score_ssh_offers
from .target_models import DNSDomainTarget
from .vocabulary import ObservationType

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .models import Evidence, ScanResult, ScanSummary

# Empty mappings are deliberate inventory surfaces. Theia emits CBOM directly.
SCORE_METHODS: dict[str, dict[str, str]] = {
    "tls": {"endpoint": "quscore-v1"},
    "cert": {"certificate": "certificate-v2"},
    "ssh": {"offered": "ssh-offers-v1"},
    "email": {
        "policy": "email-policy-v3",
        "message": "email-v2",
        "transport": "email-v2",
        "delivery": "email-v2",
        "provider": "email-v2",
    },
    "dns": {"dns": DNS_METHOD},
    "ike": {},
    "wallet": {},
    "dir": {},
    "image": {},
}


def _observed_suite(item: Evidence) -> bool:
    """An offered or negotiated suite identifies measured protocol coverage."""
    return (
        item.failure_category is None
        and item.observation_type in {ObservationType.NEGOTIATED, ObservationType.OFFERED}
        and bool(item.protocol_version)
        and bool(item.cipher_suite)
    )


def score_tls_endpoint(evidence: Sequence[Evidence]) -> QuScoreResult | None:
    """Require a measured suite before using the endpoint scorer."""
    rows = [item for item in evidence if item.protocol == "tls"]
    if not any(map(_observed_suite, rows)):
        return None
    return calculate_quscore([item.model_dump(mode="json") for item in rows])


def _verify_tls(score: QuScoreResult, result: ScanResult) -> None:
    """Recompute all points, sources and eligibility, ignoring aggregate penalty wording."""
    expected = score_tls_endpoint(result.evidence)
    if expected is None:
        raise ValueError("TLS assessment requires a measured suite")
    wording = {
        i: {"factor"}
        for i, factor in enumerate(expected.factors)
        if factor.category == ScoreCategory.CIPHER and factor.points < 0 and not factor.source
    }
    exclude = {"factors": wording}
    if score.model_dump(exclude=exclude) != expected.model_dump(exclude=exclude):
        raise ValueError("TLS assessment differs from the measured endpoint")


def _reject_secondary(summary: ScanSummary, reason: str) -> None:
    if summary.delivery_scores or summary.policy_score is not None:
        raise ValueError(reason)


def _validate_certificate(result: ScanResult) -> None:
    """Bind the grade and its explanation to one certificate at the scan time."""
    if result.summary.quscore is None:
        return
    expected = score_certificate(result.evidence, result.scan.started_at)
    if result.summary.quscore != expected or result.summary.quscore_reason != expected.reason:
        raise ValueError("certificate assessment differs from the observed certificate")


def _validate_ssh(result: ScanResult) -> None:
    """Bind SSH points to this server's successful offers."""
    if result.summary.quscore != score_ssh_offers(result.evidence, result.findings):
        raise ValueError("SSH assessment differs from the advertised offers")


def validate_assessment(result: ScanResult) -> None:
    """Check method ownership and reproduce assessments from their source observations."""
    scanner = result.scan.scanner_name
    score = result.summary.quscore
    if score is not None and SCORE_METHODS.get(scanner, {}).get(score.scope) != score.method:
        raise ValueError("incompatible scanner, method or scope")
    if isinstance(score, QuScoreResult):
        _verify_tls(score, result)
    if scanner == "ssh":
        _validate_ssh(result)
    if scanner == "cert":
        _validate_certificate(result)
    if scanner == "dns" or result.target.scheme == "dns":
        _validate_dns(result)
    _validate_email(result)


def _validate_dns(result: ScanResult) -> None:
    """Imports cannot opt into live validation by copying a resolver name."""
    collectors = [r.collector for r in result.coverage if r.collector in {"DNS", "import"}]
    if not isinstance(result.target, DNSDomainTarget) or len(collectors) != 1:
        raise ValueError("expected a DNS target and a single collection mode")
    expected = score_dns(result.target.host, result.evidence, live=collectors == ["DNS"])
    if result.summary.quscore != expected or result.summary.quscore_reason != expected.reason:
        raise ValueError("DNS assessment differs from its observations")


def _validate_email(result: ScanResult) -> None:
    """Reject delivery or policy points copied between unrelated messages."""
    summary = result.summary
    if result.target.scheme != "email" and not isinstance(summary.quscore, EmailScore):
        _reject_secondary(summary, "delivery or policy scores require an email report")
        return
    # Assembly canonicalizes evidence IDs before it can assign any grade.
    if summary.quscore is None and summary.interpretation is None:
        _reject_secondary(summary, "delivery or policy scores without a primary assessment")
        return
    primary, policy, deliveries = email_scores(
        result.evidence, result.dkim_by_evidence(), result.findings
    )
    if summary.delivery_scores != deliveries:
        raise ValueError("delivery scores differ from linked evidence")
    if summary.policy_score != policy:
        raise ValueError("policy score differs from linked DNS observations")
    if summary.quscore != primary:
        raise ValueError("email score differs from its linked evidence")
    # A standalone explanation can deny the companion publisher grade on replay.
    if policy is not None and summary.quscore_reason != primary.limitation_for(policy):
        raise ValueError("email assessment scope differs from its linked evidence")
