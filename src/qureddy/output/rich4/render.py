# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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
from qureddy.output.rich4.index import RenderIndex, build_index
from qureddy.output.rich4.tables import (
    certificate_panel,
    coverage_table,
    evidence_details,
    field_table,
    finding_details,
    finding_table,
    observation_table,
)
from qureddy.scanners.common.rollup import SEVERITY_ORDER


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
    collectors = coverage_table(result)
    if collectors is not None:
        console.print(collectors)
    console.print(observation_table(index))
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
    _print_interpretation(console, index)
    _print_traceability(console, index, verbosity)
    if verbosity >= _FULL_DETAIL_VERBOSITY:
        console.print(evidence_details(index))
        console.print(finding_details(index))
    console.print(_run_table(index, verbosity))


_FULL_DETAIL_VERBOSITY = 3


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
                ("starttls", result.target.starttls_mode),
                ("asset_ids", " | ".join(index.assets)),
            ),
        )
    )


def _print_outcome(console: Console, index: RenderIndex) -> None:
    """Print the canonical interpretation without recomputing policy."""
    result = index.result
    interpretation = result.summary.interpretation
    rows: list[tuple[str, object | None]] = [
        ("readiness", result.summary.readiness),
        ("highest_severity", result.summary.highest_severity),
        ("action", interpretation.recommended_action if interpretation else None),
    ]
    if interpretation is not None:
        rows.extend(
            (
                ("hndl_exposure", interpretation.hndl_exposure),
                ("pqc_support", interpretation.axes.pqc_support),
                ("key_exchange", interpretation.axes.key_exchange),
                ("downgrade_resistance", interpretation.axes.downgrade_resistance),
                ("authentication", interpretation.axes.authentication),
                ("protocol_hygiene", interpretation.axes.protocol_hygiene),
                ("reason_codes", " | ".join(interpretation.reason_codes)),
            )
        )
    console.print(field_table("Outcome", rows))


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
    dependency_text = " | ".join(_dependency_text(item, verbosity) for item in result.dependencies)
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


def _dependency_text(dependency: RuntimeDependency, verbosity: int) -> str:
    """Render dependency identity and reveal its local path only at ``-vvv``."""
    name = dependency.name
    version = dependency.version or "unknown"
    if verbosity < _FULL_DETAIL_VERBOSITY:
        return f"{name}/{version}"
    return f"{name}/{version} ({dependency.path or 'path unavailable'})"


if TYPE_CHECKING:
    from qureddy.core.models import Finding, RuntimeDependency, ScanResult, Severity
