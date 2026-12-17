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
        force_terminal=False,
        no_color=bool(os.environ.get("NO_COLOR")),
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
    if verbosity >= _FULL_DETAIL_VERBOSITY:
        console.print(evidence_details(index))
        console.print(finding_details(index))
    console.print(_run_table(index))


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
            "Identity",
            (
                ("scan_id", result.scan.scan_id),
                ("locator", result.target.locator),
                ("host", result.target.host),
                ("port", result.target.port),
                ("sni", result.target.sni),
                ("subject", result.target.subject),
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


def _run_table(index: RenderIndex) -> Table:
    """Print run and dependency provenance."""
    result = index.result
    dependency_text = " | ".join(
        f"{item.name}/{item.version or 'unknown'}" for item in result.dependencies
    )
    return field_table(
        "Run",
        (
            ("schema", result.schema_version),
            ("status", result.scan.status),
            ("scanner", f"{result.scan.scanner_name} {result.scan.scanner_version}"),
            ("started", result.scan.started_at),
            ("completed", result.scan.completed_at),
            ("attempts", result.scan.total_attempts),
            ("finding_count", result.summary.finding_count),
            ("dependencies", dependency_text),
            (
                "policy",
                result.summary.interpretation.policy_id if result.summary.interpretation else None,
            ),
        ),
    )


if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult, Severity
