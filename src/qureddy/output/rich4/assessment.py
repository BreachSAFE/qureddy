# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical grades, inventory and policy observations for the Rich4 assessment."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text

from qureddy.core.models import AxisStatus, HygieneStatus, Readiness
from qureddy.core.quscore import QUSCORE_MIN, QuScoreResult
from qureddy.core.ssh_score import SSHScore
from qureddy.output.rich4.styles import nist_level_style, outcome_style, severity_style, styled
from qureddy.output.rich4.tables import field_table
from qureddy.scanners.common.rollup import cwe_severities

if TYPE_CHECKING:
    from rich.console import Console

    from qureddy.core.models import Finding, ScanResult, Severity


def _print_assessment(console: Console, result: ScanResult) -> None:
    """Show the recorded grade and its contributing factors together."""
    interpretation = result.summary.interpretation
    decision_rows: list[tuple[str, object | None]] = [
        ("QuScore", _quscore_value(result.summary.quscore, result.summary.quscore_reason)),
        ("Readiness", _readiness_value(result.summary.readiness)),
        (
            "Highest severity",
            _severity_value(result.summary.highest_severity, result.summary.finding_count),
        ),
        ("CWE exposure", _cwe_exposure(result.findings)),
        *_nist_rows(result),
    ]
    if interpretation is not None:
        decision_rows.append(
            (
                "Recommendation",
                styled(interpretation.recommended_action, "yellow"),
            )
        )
    console.print(field_table("Assessment", decision_rows))
    _print_factors(console, result)


def _print_factors(console: Console, result: ScanResult) -> None:
    """Only a recorded score has factors. Keep ungraded evidence ungraded."""
    score = result.summary.quscore
    if isinstance(score, (SSHScore, QuScoreResult)):
        rows = [
            (
                styled(
                    f"{f.points:+d}",
                    "green" if f.points > 0 else ("red" if f.points < 0 else "yellow"),
                ),
                f.factor,
            )
            for f in score.factors
        ]
        label = (
            "SSH offers"
            if isinstance(score, SSHScore)
            else ("TLS" if result.target.scheme == "tls" else "Certificate")
        )
        console.print(field_table(f"{label} · {QUSCORE_MIN} base points", rows))


def print_outcome(console: Console, result: ScanResult) -> None:
    """Print the decision and observation scopes without recomputing policy."""
    _print_assessment(console, result)
    interpretation = result.summary.interpretation
    if interpretation is not None:
        console.print(
            field_table(
                "Key observations",
                (
                    (
                        "Harvest-now exposure",
                        styled(
                            interpretation.display.future_quantum_risk,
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
                        _axis_value("protocol_hygiene", interpretation.hygiene_status),
                    ),
                ),
            )
        )


def _readiness_value(readiness: Readiness) -> Text:
    """Render a compact operator label without changing the canonical readiness enum."""
    label = {
        Readiness.QUANTUM_SAFE: "Quantum Safe: OK",
        Readiness.TRANSITIONAL_HYBRID: "Hybrid: OK",
        Readiness.QUANTUM_VULNERABLE: "Quantum Vulnerable: REVIEW",
        Readiness.CLASSICALLY_WEAK: "Classically Weak: REVIEW",
        Readiness.UNKNOWN: "Unknown: REVIEW",
        Readiness.NOT_APPLICABLE: "Not applicable",
    }[readiness]
    return styled(label, outcome_style(readiness))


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
        "ok": "Acceptable",
        "acceptable": "Acceptable",
        "action_needed": "Review recommended",
        "weak": "Weak algorithms observed",
        "not_testable": "Not testable",
        "unknown": "Unknown",
    },
}


def _axis_value(field: str, axis: AxisStatus | HygieneStatus) -> Text:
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
    if levels is None and result.target.scheme != "tls":
        label = "NIST inventory" if result.target.scheme == "email" else "NIST levels"
        return [(label, _nist_levels(result.summary.nist_quantum_security_levels))]
    rows = []
    for basis in ("negotiated", "best_offered", "floor"):
        level = getattr(levels, basis) if levels is not None else None
        rows.append((f"NIST {basis.replace('_', ' ')}", styled(level, nist_level_style(level))))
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
    "B": "green",
    "C": "yellow",
    "D": "orange1",
    "F": "bold red",
}


def _quscore_value(quscore: SSHScore | QuScoreResult | None, reason: str | None = None) -> Text:
    """Render QuScore with grade and color-coded rating."""
    if quscore is None:
        return styled(f"— {reason}" if reason else "—", "dim")
    rating_value = quscore.rating.value
    style = _QUSCORE_RATING_STYLES.get(rating_value, "dim")
    scope = " · SSH offers" if isinstance(quscore, SSHScore) else ""
    return styled(f"{quscore.score} ({rating_value}){scope}", style)
