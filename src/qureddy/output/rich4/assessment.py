# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ScanResult → scoped grades, limitations, observed facts and factor sources."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text

from qureddy.core.certificate_score import CertificateScore
from qureddy.core.coverage import CoverageState
from qureddy.core.dns_score import DNS_POLICY, DNSScore
from qureddy.core.email_score import DKIM_COVERAGE_MAX, MESSAGE_MAX, SIGNATURE_MAX, EmailScore
from qureddy.core.models import AxisStatus, Readiness
from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN, QuScoreResult
from qureddy.core.rules import rule_text
from qureddy.core.target_models import EmailDomainTarget
from qureddy.core.vocabulary import SIGNATURE_ONLY_PROTOCOLS
from qureddy.output.rich4.signature import signature_assessment
from qureddy.output.rich4.styles import nist_level_style, outcome_style, severity_style, styled
from qureddy.output.rich4.tables import field_table
from qureddy.output.rich4.tls import tls_breakdown, tls_panel
from qureddy.output.tls_assessment import TLS_SCOPES
from qureddy.scanners.common.rollup import cwe_severities

if TYPE_CHECKING:
    from collections.abc import Iterator

    from rich.console import Console

    from qureddy.core.evaluation import PostureEvaluation
    from qureddy.core.models import Finding, ScanResult, ScanScore, ScanSummary, Severity

_SCOPE_LABELS = {
    **TLS_SCOPES,
    "certificate": "Certificate",
    "dns": rule_text(DNS_POLICY, "title"),
    "offered": "SSH offers",
    "ike_exposure": "IKE exposure",
    "message": "Email message",
    "delivery": "Email delivery",
    "transport": "SMTP transport",
    "policy": "Email policy",
    "provider": "Provider report",
}


def _print_assessment(console: Console, result: ScanResult, *, verbosity: int) -> None:
    """Keep the subject and any limitation beside the grade, even at normal verbosity."""
    summary = result.summary
    interpretation = summary.interpretation
    score = summary.quscore
    minimal = _non_delivery(result) or isinstance(score, DNSScore)
    grade = _quscore_value(score, summary.quscore_reason)
    rows: list[tuple[str, object | None]] = []
    if isinstance(score, QuScoreResult):
        title = "Endpoint context"
        console.print(tls_panel(result, score, grade))
        console.print(tls_breakdown(score, show_sources=verbosity > 0))
    else:
        title = rule_text(DNS_POLICY, "assessment") if isinstance(score, DNSScore) else "Assessment"
        rows.append(("QuScore", grade))
    risk, methods = signature_assessment(summary.signature_exposure)
    if risk is not None:
        rows.append(("Signature forgery", risk))
    if not isinstance(score, QuScoreResult):
        rows.extend(_score_details(result, minimal=minimal))
    if not isinstance(score, DNSScore):
        rows.append(_readiness_row(result))
    if not isinstance(score, QuScoreResult):
        severity = _severity_value(summary.highest_severity, summary.finding_count)
        rows.append(("Highest severity", severity))
    rows.extend(_inventory_rows(result, omit_empty=minimal))
    if interpretation is not None:
        rows.append(("Recommendation", styled(interpretation.recommended_action, "yellow")))
    console.print(field_table(title, rows))
    if methods is not None:
        console.print(methods)


def _dns_details(score: DNSScore) -> Iterator[tuple[str, object | None]]:
    yield _SCOPE_LABELS["dns"], score.headline
    if score.delegation:
        yield (
            rule_text(DNS_POLICY, "delegation_label"),
            rule_text(DNS_POLICY, f"delegation_{score.delegation}"),
        )
    yield "Direct publication", score.publication
    yield "Coverage", score.coverage
    if score.progress:
        yield rule_text(DNS_POLICY, "progress_label"), score.progress
    yield "Details", score.detail
    if score.remediation:
        yield "Action", score.remediation


def _score_details(result: ScanResult, *, minimal: bool) -> Iterator[tuple[str, object | None]]:
    """Preserve the separate purpose, limitations and policy subtotal of each grade."""
    summary = result.summary
    score = summary.quscore
    if isinstance(score, DNSScore):
        yield from _dns_details(score)
    else:
        if minimal:
            yield from _delivery_gaps(result)
        if isinstance(score, CertificateScore):
            yield "Purpose", score.purpose
        if score is not None and summary.quscore_reason:
            yield "Limitation", styled(summary.quscore_reason, "yellow")
    if (policy := summary.policy_score) is not None:
        yield "Policy QuScore", _quscore_value(policy)
        yield "Policy limitation", styled(policy.limitation, "yellow")
    if isinstance(score, EmailScore) and not minimal:
        yield from _mail_points(score)


def _non_delivery(result: ScanResult) -> bool:
    """Provider and policy reports have no individual delivery to break down."""
    score = result.summary.quscore
    if isinstance(result.target, EmailDomainTarget) and result.target.is_message:
        return True
    return isinstance(score, EmailScore) and score.scope in {"policy", "provider"}


def _delivery_gaps(result: ScanResult) -> list[tuple[str, str]]:
    """Preserve the collector's explanation when no delivery was measured."""
    return [
        ("Coverage", item.reason)
        for item in result.coverage
        if item.scope == "Delivery" and item.state == CoverageState.NOT_RUN and item.reason
    ]


def _inventory_rows(result: ScanResult, *, omit_empty: bool) -> list[tuple[str, Text]]:
    """Keep recorded weaknesses and levels even if the assessment has no grade."""
    rows = []
    if not omit_empty or any(item.cwe_ids for item in result.findings):
        rows.append(("CWE exposure", _cwe_exposure(result.findings)))
    if not omit_empty or result.summary.nist_levels or result.summary.nist_quantum_security_levels:
        rows.extend(_nist_rows(result))
    return rows


def _mail_points(score: EmailScore) -> Iterator[tuple[str, object | None]]:
    """Display independent components without deriving new claims from an inventory."""
    yield "Assessment status", score.status
    if score.transport != "unreported":
        yield "SMTP TLS points", score.smtp_tls_points
        yield "Peer check points", score.peer_points
        yield "TLS peer check", score.peer_validation
        signatures = (
            f"Certificate {score.certificate_signature}, handshake {score.handshake_signature}"
        )
        yield "TLS signatures", signatures
    yield from _signature_points(score)
    yield "DKIM verdict", ", ".join(score.dkim)


def _signature_points(score: EmailScore) -> Iterator[tuple[str, object | None]]:
    """Declarations and failed checks earn no verified signature or coverage credit."""
    if score.scope != "message":
        yield "Signature points", score.signature_points
        yield "DKIM coverage points", score.dkim_points
    elif score.signature_points and score.dkim_points is not None:
        yield "Signature strength", f"{score.signature_points}/{SIGNATURE_MAX}"
        yield "DKIM coverage", f"{score.dkim_points}/{DKIM_COVERAGE_MAX}"


def _factor_basis(score: ScanScore) -> str:
    """Show the units of the contributing factors before normalization."""
    if isinstance(score, DNSScore):
        if score.gaps:
            return f"{score.units} measured units · partial coverage"
        return f"{score.units}/{score.budget} units scaled to {QUSCORE_MIN}-{QUSCORE_MAX}"
    if score.score is None:
        return "partial evidence"
    basis = f"{QUSCORE_MIN} base points"
    if (
        isinstance(score, EmailScore)
        and score.scope == "message"
        and score.message_points is not None
    ):
        basis += f" · {score.message_points}/{MESSAGE_MAX} scaled to {QUSCORE_MIN}-{QUSCORE_MAX}"
    if score.raw_score != score.score:
        basis += f" · capped at {score.score}"
    return basis


def _factor_rows(score: ScanScore, *, show_sources: bool) -> list[tuple[Text, Text]]:
    rows = []
    for factor in score.factors:
        points = factor.points
        style = "green" if points > 0 else ("red" if points < 0 else "yellow")
        detail = Text(factor.factor)
        if show_sources and factor.source:
            detail.append(f"\n{factor.source}", style="dim")
        rows.append((styled(f"{points:+d}", style), detail))
    return rows


def _print_factors(
    console: Console, score: ScanScore | None, *, show_sources: bool = False
) -> None:
    """Keep evidence attribution on its factor, including penalties and zero points."""
    if score is None or not score.factors:
        return
    rows = _factor_rows(score, show_sources=show_sources)
    label = _SCOPE_LABELS[score.scope]
    title = f"{label} · {_factor_basis(score)}"
    table = field_table(title, rows)
    if score.scope == "message":
        table.min_width = len(title)
    console.print(table)


def print_outcome(console: Console, result: ScanResult, *, verbosity: int = 0) -> None:
    """Use the reported facts for subjects without a TLS endpoint assessment."""
    summary = result.summary
    assessment = summary.interpretation
    if assessment and result.scan.scanner_name == "ike" and summary.quscore is not None:
        console.print(
            field_table(
                "Assessment",
                [
                    ("QuScore", _quscore_value(summary.quscore)),
                    ("IKE result", assessment.headline),
                    ("Response", assessment.display.evaluation.summary),
                    ("Scope", summary.quscore_reason),
                    ("Recommendation", styled(assessment.recommended_action, "yellow")),
                ],
            )
        )
        _print_factors(console, summary.quscore, show_sources=verbosity > 0)
        return
    _print_assessment(console, result, verbosity=verbosity)
    if result.target.scheme in {"cert", "dns", "email"} | SIGNATURE_ONLY_PROTOCOLS:
        _print_observations(console, summary)
        for score in (summary.quscore, summary.policy_score):
            _print_factors(console, score, show_sources=verbosity > 0)
        return
    if not isinstance(summary.quscore, QuScoreResult):
        _print_factors(console, summary.quscore, show_sources=verbosity > 0)
    _print_endpoint_observations(console, summary)


def _additional_facts(evaluation: PostureEvaluation) -> list[str]:
    # The assessment already displays the headline, including unmeasured SMTP transport.
    return [
        fact for fact in evaluation.observed_facts if not evaluation.protection.endswith(f"{fact}.")
    ]


def _print_observations(console: Console, summary: ScanSummary) -> None:
    """Use the canonical facts, including provenance and limits, in their reported order."""
    interpretation = summary.interpretation
    if interpretation is None:
        return
    evaluation = interpretation.display.evaluation
    rows: list[tuple[str, object]] = []
    score = summary.quscore
    if isinstance(score, EmailScore) and score.scope in {"delivery", "transport"}:
        exposure = styled(evaluation.hndl_risk, outcome_style(interpretation.hndl_exposure))
        rows.append(("Harvest-now exposure", exposure))
    elif evaluation.hndl_risk and evaluation.hndl_risk not in interpretation.headline:
        rows.append(("Scope", Text(evaluation.hndl_risk)))
    facts = _additional_facts(evaluation)
    if facts:
        rows.append(("Evidence", Text("\n".join(facts))))
    if rows:
        console.print(field_table("Key observations", rows))


def _print_endpoint_observations(console: Console, summary: ScanSummary) -> None:
    """Keep the endpoint axes separate from the score factors."""
    interpretation = summary.interpretation
    if interpretation is not None:
        console.print(
            field_table(
                "Key observations",
                (
                    (
                        "Harvest-now exposure",
                        styled(
                            interpretation.display.evaluation.hndl_risk,
                            outcome_style(interpretation.hndl_exposure),
                        ),
                    ),
                    (
                        "Downgrade resistance",
                        _axis_value(
                            "downgrade_resistance", interpretation.axes.downgrade_resistance
                        ),
                    ),
                    (
                        "Authentication",
                        _axis_value("authentication", interpretation.axes.authentication),
                    ),
                    (
                        "Protocol hygiene",
                        _axis_value("protocol_hygiene", interpretation.axes.protocol_hygiene),
                    ),
                ),
            )
        )


def _readiness_row(result: ScanResult) -> tuple[str, Text]:
    """Use the scoped assessment before falling back to the readiness vocabulary."""
    summary = result.summary
    readiness = summary.readiness
    if result.target.scheme in {"cert", "email"} and summary.interpretation is not None:
        return "Readiness", styled(summary.interpretation.headline, outcome_style(readiness))
    label = {
        Readiness.QUANTUM_SAFE: "Quantum Safe: OK",
        Readiness.TRANSITIONAL_HYBRID: "Hybrid: OK",
        Readiness.QUANTUM_VULNERABLE: "Quantum Vulnerable: REVIEW",
        Readiness.CLASSICALLY_WEAK: "Classically Weak: REVIEW",
        Readiness.UNKNOWN: "Unknown: REVIEW",
        Readiness.NOT_APPLICABLE: "Not applicable",
    }[readiness]
    return "Readiness", styled(label, outcome_style(readiness))


def _severity_value(severity: Severity | None, count: int) -> Text:
    """Render highest severity with total finding context."""
    if severity is None:
        return styled(None, "dim")
    return styled(f"{severity.value.title()} · {count} total", outcome_style(severity))


def _cwe_exposure(findings: tuple[Finding, ...]) -> Text:
    """Summarize canonical CWE IDs, retaining their most severe source."""
    ranked = cwe_severities(findings)
    if not ranked:
        return styled(None, "dim")
    rendered = Text()
    for index, (cwe_id, severity) in enumerate(ranked):
        if index:
            rendered.append(" · ")
        rendered.append(cwe_id, style=severity_style(severity))
    return rendered


_AXIS_LABELS: dict[str, dict[str, str]] = {
    "downgrade_resistance": {
        "action_needed": "Fallback remains possible",
        "acceptable": "No downgrade concern observed",
        "not_applicable": "Not applicable",
        "not_testable": "Not testable",
        "unknown": "Unknown",
    },
    "authentication": {
        "classical": "Classical",
        "pure_pq": "Post-quantum",
        "not_applicable": "Not applicable",
        "not_testable": "Not testable",
        "unknown": "Unknown",
    },
    "protocol_hygiene": {
        "acceptable": "Acceptable",
        "action_needed": "Review recommended",
        "not_applicable": "Not applicable",
        "not_testable": "Not testable",
        "unknown": "Unknown",
    },
}


def _axis_value(field: str, axis: AxisStatus) -> Text:
    """Render one axis with field-specific human wording and shared state colors."""
    label = _AXIS_LABELS[field].get(axis.value, axis.value)
    style = (
        "cyan"
        if field == "authentication" and axis is AxisStatus.CLASSICAL
        else outcome_style(axis)
    )
    return styled(label, style)


def _nist_rows(result: ScanResult) -> list[tuple[str, Text]]:
    """Keep signature-only summaries distinct from the three exchange measurements."""
    levels = result.summary.nist_levels
    inventory = result.summary.nist_quantum_security_levels
    email = result.target.scheme == "email"
    if levels is None and result.target.scheme != "tls":
        return [("NIST inventory" if email else "NIST levels", _nist_levels(inventory))]
    rows = []
    for basis in ("negotiated", "best_offered", "floor"):
        level = getattr(levels, basis) if levels is not None else None
        if email and level is None:
            continue
        rows.append((f"NIST {basis.replace('_', ' ')}", styled(level, nist_level_style(level))))
    if email:
        rows.append(("NIST inventory", _nist_levels(inventory)))
    return rows


def _nist_levels(levels: tuple[int, ...] | None) -> Text:
    """Render each observed NIST category independently so mixed evidence stays legible."""
    if levels is None:
        return styled(None, nist_level_style(None))
    rendered = Text()
    for index, level in enumerate(levels):
        if index:
            rendered.append(", ")
        rendered.append(str(level), style=nist_level_style(level))
    return rendered


_QUSCORE_RATING_STYLES: dict[str, str] = {
    "A+": "bold green",
    "A": "bold green",
    "B+": "green",
    "B": "green",
    "C": "yellow",
    "D": "orange1",
    "F": "bold red",
}


def score_label(score: ScanScore) -> str:
    """Keep a measured subtotal visible even when its letter is withheld."""
    if (number := score.score) is None:
        return "No numeric grade"
    rating = score.rating
    return f"{number} ({rating.value if rating else 'provisional'})"


def _ungraded_value(score: ScanScore) -> Text:
    """Keep an incomplete DNS policy separate from missing cryptographic evidence."""
    if score.scope in {"dns", "policy"}:
        return styled(f"{_SCOPE_LABELS[score.scope]} · ungraded", "dim")
    state = score.status.title() if isinstance(score, EmailScore | CertificateScore) else "Unrated"
    return styled(f"{state} · {_SCOPE_LABELS[score.scope]}", "yellow")


def _quscore_value(score: ScanScore | None, reason: str | None = None) -> Text:
    """Use the score's own scope, independent of the target locator."""
    if score is None:
        return styled(f"— {reason}" if reason else "—", "dim")
    if score.score is None:
        return _ungraded_value(score)
    rating = score.rating
    style = _QUSCORE_RATING_STYLES.get(rating.value, "dim") if rating else "yellow"
    label = f" · {_SCOPE_LABELS[score.scope]}"
    if score.scope == "policy":
        label += " only"
    return Text(f"{score_label(score)}{label}", style=style)
