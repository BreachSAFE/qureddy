# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Terminal composition for Rich4."""

from __future__ import annotations

import os
import sys
from typing import IO, TYPE_CHECKING

from rich.console import Console
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from qureddy._branding import HEADER
from qureddy.core.models import AxisStatus, HygieneStatus, Readiness
from qureddy.core.quscore import QUSCORE_MIN, QuScoreResult
from qureddy.core.ssh_score import SSHScore
from qureddy.output.rich4.commands import commands_table
from qureddy.output.rich4.email import email_tables
from qureddy.output.rich4.errors import errors_table
from qureddy.output.rich4.index import RenderIndex, build_index
from qureddy.output.rich4.styles import nist_level_style, outcome_style, severity_style, styled
from qureddy.output.rich4.tables import (
    certificate_panel,
    coverage_table,
    evidence_details,
    field_table,
    finding_details,
    finding_table,
    observation_table,
    tls13_suite_table,
    wallet_summary_table,
)
from qureddy.scanners.common.rollup import SEVERITY_ORDER, cwe_severities


def render_rich4(
    result: ScanResult,
    stream: IO[str] | None = None,
    *,
    verbosity: int = 0,
    min_severity: Severity | None = None,
) -> None:
    """Render canonical identity, outcome, observations, findings, and run data."""
    index = build_index(result)
    console = Console(
        file=stream if stream is not None else sys.stdout,
        no_color="NO_COLOR" in os.environ,
        highlight=False,
        width=80,
        legacy_windows=False,
    )
    console.print(Text(HEADER, style="bold cyan"))
    console.print(Rule(Text(f"QuReddy Rich4: {result.target.locator}")))
    _print_identity(console, index)
    _print_outcome(console, index)
    _print_optional_table(console, coverage_table(result))
    for table in email_tables(result, detail=verbosity >= _FULL_DETAIL_VERBOSITY):
        console.print(table)
    _print_optional_table(console, wallet_summary_table(result))
    console.print(observation_table(index, verbosity=verbosity))
    _print_tls13_suite_table(console, result)
    certificate = certificate_panel(result)
    if certificate is not None:
        console.print(certificate)
    shown_findings = _filter_by_min_severity(result.findings, min_severity)
    console.print(
        Text(
            f"Findings (showing {len(shown_findings)} of {len(result.findings)})",
            style="bold cyan",
        )
    )
    console.print(finding_table(index, findings=shown_findings))
    if verbosity >= _FULL_DETAIL_VERBOSITY:
        _print_interpretation(console, index)
    _print_traceability(console, index, verbosity)
    if verbosity >= _FULL_DETAIL_VERBOSITY:
        console.print(evidence_details(index))
        console.print(finding_details(index))
        commands = commands_table(result)
        if commands is not None:
            console.print(commands)
    errors = errors_table(result)
    if errors is not None:
        console.print(errors)
    console.print(_run_table(index, verbosity))


_FULL_DETAIL_VERBOSITY = 3


def _print_tls13_suite_table(console: Console, result: ScanResult) -> None:
    """Print the explicit TLS 1.3 suite sweep when canonical evidence contains it."""
    suite_table = tls13_suite_table(result)
    if suite_table is not None:
        console.print(suite_table)


def _print_optional_table(console: Console, table: Table | None) -> None:
    """Print a table when its canonical source has rows."""
    if table is not None:
        console.print(table)


def _filter_by_min_severity(
    findings: tuple[Finding, ...],
    min_severity: Severity | None,
) -> tuple[Finding, ...]:
    """Keep findings at or above the human-output severity threshold."""
    if min_severity is None:
        return findings
    threshold = SEVERITY_ORDER[min_severity]
    return tuple(item for item in findings if SEVERITY_ORDER[item.severity] >= threshold)


def _print_identity(console: Console, index: RenderIndex) -> None:
    """Print stable run, target, and asset identity."""
    result = index.result
    console.print(
        field_table(
            "Scan identity",
            (
                ("scan_id", result.scan.scan_id),
                ("locator", result.target.locator),
                ("host", result.target.host),
                ("port", result.target.port),
                ("sni", result.target.sni),
                ("subject", result.target.subject),
                ("scheme", result.target.scheme),
                *result.target.transport_fields().items(),
                ("asset_ids", " | ".join(index.assets)),
            ),
        )
    )


def _print_assessment(console: Console, result: ScanResult) -> None:
    """Show the grade and its recorded SSH factors together."""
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
    score = result.summary.quscore
    if isinstance(score, (SSHScore, QuScoreResult)):
        rows = [
            (styled(f"{f.points:+d}", "green" if f.points > 0 else ("red" if f.points < 0 else "yellow")), f.factor)
            for f in score.factors
        ]
        label = "SSH offers" if isinstance(score, SSHScore) else ("TLS" if result.target.scheme == "tls" else "Certificate")
        console.print(field_table(f"{label} · {QUSCORE_MIN} base points", rows))


def _print_outcome(console: Console, index: RenderIndex) -> None:
    """Print the decision and observation scopes without recomputing policy."""
    _print_assessment(console, index.result)
    interpretation = index.result.summary.interpretation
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
        return [("NIST levels", _nist_levels(result.summary.nist_quantum_security_levels))]
    rows = []
    if result.target.scheme == "email":
        rows.append(("NIST inventory", _nist_levels(result.summary.nist_quantum_security_levels)))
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


def _print_interpretation(console: Console, index: RenderIndex) -> None:
    """Print the canonical policy explanation without deriving a new verdict."""
    interpretation = index.result.summary.interpretation
    if interpretation is None:
        return
    display = interpretation.display
    console.print(
        field_table(
            "Interpretation",
            (
                ("headline", interpretation.headline),
                ("effective", interpretation.effective),
                ("overall_status", display.overall_status),
                ("quantum_protection", display.quantum_protection),
                ("future_quantum_risk", display.future_quantum_risk),
                ("current_hygiene", display.current_hygiene),
                ("policy", f"{interpretation.policy_id}/{interpretation.policy_version}"),
                ("evidence_refs", " | ".join(interpretation.evidence_refs)),
            ),
        )
    )


def _print_traceability(console: Console, index: RenderIndex, verbosity: int) -> None:
    """Print graph counts and full canonical IDs only at maximum verbosity."""
    result = index.result
    rows: list[tuple[str, object | None]] = [
        ("assets", len(index.assets)),
        ("evidence", len(index.evidence)),
        ("findings", len(index.findings)),
        ("finding_hashes", sum(item.finding_hash is not None for item in index.findings.values())),
        ("coverage_receipts", len(result.coverage)),
    ]
    if result.summary.interpretation is not None:
        rows.append(
            ("interpretation_evidence_refs", len(result.summary.interpretation.evidence_refs))
        )
    if verbosity >= _FULL_DETAIL_VERBOSITY:
        rows.extend(
            (
                ("asset_ids", " | ".join(index.assets)),
                ("evidence_ids", " | ".join(index.evidence)),
                ("finding_ids", " | ".join(index.findings)),
            )
        )
    console.print(field_table("Traceability", rows))


def _run_table(index: RenderIndex, verbosity: int) -> Table:
    """Print run and dependency provenance."""
    result = index.result
    dependency_text = " | ".join(
        _dependency_text(item, result.coverage, verbosity) for item in result.dependencies
    )
    duration = result.scan.completed_at - result.scan.started_at
    provenance = result.scan.provenance
    return field_table(
        "Run",
        (
            ("schema", result.schema_version),
            ("status", result.scan.status),
            ("scanner", f"{result.scan.scanner_name} {result.scan.scanner_version}"),
            ("started", result.scan.started_at),
            ("completed", result.scan.completed_at),
            ("duration", f"{duration.total_seconds():.3f}s"),
            ("attempts", result.scan.total_attempts),
            ("finding_count", result.summary.finding_count),
            ("dependencies", dependency_text),
            (
                "policy",
                result.summary.interpretation.policy_id if result.summary.interpretation else None,
            ),
            ("source_revision", provenance.source_revision if provenance else None),
            ("source_dirty", provenance.source_dirty if provenance else None),
            ("container_digest", provenance.container_digest if provenance else None),
        ),
    )


def _dependency_text(
    dependency: RuntimeDependency,
    coverage: tuple[CoverageReceipt, ...],
    verbosity: int,
) -> str:
    """Render dependency identity and reveal its local path only at ``-vvv``."""
    label = _dependency_label(dependency, coverage)
    if verbosity < _FULL_DETAIL_VERBOSITY:
        return label
    return f"{label} ({dependency.path or 'path unavailable'})"


def _dependency_label(
    dependency: RuntimeDependency,
    coverage: tuple[CoverageReceipt, ...],
) -> str:
    """Render the safe dependency label without exposing its local path."""
    name = dependency.name
    runtime_receipt = next(
        (item for item in coverage if item.runtime == name and item.scope == "runtime"),
        None,
    )
    if runtime_receipt is not None and runtime_receipt.state.value == "not_run":
        reason = runtime_receipt.reason or "not_run"
        label = f"{name}/not-run ({reason})"
    elif dependency.version:
        label = f"{name}/{dependency.version}"
    elif dependency.failure_category is not None:
        label = f"{name}/unavailable ({dependency.failure_category.value})"
    else:
        label = f"{name}/unavailable"
    return label


if TYPE_CHECKING:
    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.models import Finding, RuntimeDependency, ScanResult, Severity
    from qureddy.core.quscore import QuScoreResult
