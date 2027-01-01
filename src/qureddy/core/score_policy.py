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
from .protocol_score import score_ike_exposure
from .quscore import calculate_quscore
from .ssh_score import score_ssh_offers
from .target_models import DNSDomainTarget

if TYPE_CHECKING:
    from .models import ScanResult, ScanSummary

# Empty mappings are deliberate inventory surfaces. Theia emits CBOM directly.
SCORE_METHODS: dict[str, dict[str, str]] = {
    "tls": dict.fromkeys(("session", "tls_probe", "tls_offer"), "quscore-tls-v2"),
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
    "ike": {"ike_exposure": "ike-exposure-v2"},
    "wallet": {},
    "dir": {},
    "image": {},
}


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


def _validate_ike(result: ScanResult) -> None:
    """Bind the exposure grade to the decisive observation and its own finding."""
    expected, reason = score_ike_exposure(result.evidence)
    if result.summary.quscore != expected:
        raise ValueError("IKE exposure assessment differs from the observed response")
    if expected is None:
        return
    source = expected.factors[0].source
    if (
        result.target.scheme != "ike"
        or result.summary.quscore_reason != reason
        or not any(
            f.rule_id == expected.rule_id and source in f.evidence_ids for f in result.findings
        )
    ):
        raise ValueError("IKE exposure requires the matching finding and scope")


def validate_assessment(result: ScanResult) -> None:
    """Check method ownership and reproduce assessments from their source observations."""
    scanner = result.scan.scanner_name
    score = result.summary.quscore
    if score is not None and SCORE_METHODS.get(scanner, {}).get(score.scope) != score.method:
        raise ValueError("incompatible scanner, method or scope")
    if validate := _SCANNER_VALIDATORS.get(scanner):
        validate(result)
    if scanner == "dns" or result.target.scheme == "dns":
        _validate_dns(result)
    _validate_email(result)


def _validate_tls(result: ScanResult) -> None:
    """A completed negotiation still requires its score if both derived fields are missing."""
    expected = calculate_quscore(result.evidence)
    if result.summary.quscore != expected or (
        expected is not None and result.summary.quscore_reason != expected.limitation
    ):
        raise ValueError("TLS assessment differs from the observed path or endpoint leaf")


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
    _verify_email_scores(result)


def _verify_email_scores(result: ScanResult) -> None:
    """Reproduce each linked score before accepting the report's explanation."""
    summary = result.summary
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


# DNS and email validation additionally depend on the target and linked assessments.
_SCANNER_VALIDATORS = {
    "tls": _validate_tls,
    "ssh": _validate_ssh,
    "ike": _validate_ike,
    "cert": _validate_certificate,
}
