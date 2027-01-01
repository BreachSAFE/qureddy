# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Scored path + endpoint observations → TLS assessment panel and score breakdown."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN
from qureddy.core.vocabulary import AxisStatus
from qureddy.output.rich4.styles import outcome_style, styled
from qureddy.output.tls_assessment import breakdown, score_bar, tls_details, tls_trust

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult
    from qureddy.core.quscore import QuScoreResult


def _trust_rows(rows: Table, result: ScanResult) -> None:
    if check := tls_trust(result):
        code = check.get("chain_error")
        chain = "Verified" if code == "0" else f"Failed (OpenSSL {code})" if code else "Unknown"
        name = check.get("name", "unknown")
        rows.add_row("", chain, "Certificate chain")
        rows.add_row("", f"{check['reference']} · {name}", "Certificate SAN")


def _assessment_rows(
    result: ScanResult, score: QuScoreResult, fields: dict[str, str]
) -> tuple[tuple[str, str, str], ...]:
    """Report scan severity separately from scored transport and issuer evidence."""
    summary = result.summary
    severity = summary.highest_severity
    total = "1 finding" if (count := summary.finding_count) == 1 else f"{count} findings"
    highest = f"{severity.value.title()} · {total}" if severity else total
    protection = "Negotiated protection" if score.scope == "session" else "Path protection"
    return (
        (highest, "Highest severity", outcome_style(severity)),
        (
            fields["protection"],
            protection,
            "green" if fields["protection"] in {"Hybrid", "Post-quantum"} else "yellow",
        ),
        (
            fields["fallback"],
            "Fallback exposure",
            outcome_style(AxisStatus(fields["fallback_status"])),
        ),
        (fields["issuer"], "Leaf issuer", "cyan"),
        (
            score.status.title(),
            "Evidence status",
            "green" if score.status == "assessed" else "yellow",
        ),
    )


def tls_panel(result: ScanResult, score: QuScoreResult, grade: Text) -> Panel:
    """Keep scan-wide severity distinct from the path that earned the score."""
    fields = tls_details(result, score)
    summary = result.summary
    heading = Table.grid(expand=True)
    heading.add_column(ratio=1, overflow="fold")
    heading.add_column(justify="right", no_wrap=True)
    heading.add_row(
        styled(result.target.locator.removeprefix("tls://"), "bold"),
        styled(fields["protocol"], "bold cyan"),
    )

    rows = Table.grid(padding=(0, 1), expand=True)
    rows.add_column(width=1)
    rows.add_column(ratio=3, overflow="fold")
    rows.add_column(ratio=2, style="dim")
    rows.add_row(Text("●", style=grade.style), grade, "QuScore™")
    rows.add_row("", Text(score_bar(score), style=grade.style), f"{QUSCORE_MIN} to {QUSCORE_MAX}")
    rows.add_row("", "", "")
    details = _assessment_rows(result, score, fields)
    for value, label, tone in details:
        rows.add_row(styled("●", tone), styled(value, "bold"), label)
    _trust_rows(rows, result)
    content: list[Table | Text] = [heading, Text(), rows]
    if summary.quscore_reason:
        content.append(styled(summary.quscore_reason, "yellow"))
    return Panel(
        Group(*content), title="Assessment", title_align="left", border_style="cyan", padding=(0, 2)
    )


def tls_breakdown(score: QuScoreResult, *, show_sources: bool) -> Table:
    """Show the published total and retain source IDs when verbosity requests them."""
    table = Table(box=box.SIMPLE, expand=True, header_style="bold cyan", pad_edge=False)
    table.add_column("Score breakdown", no_wrap=True)
    table.add_column("", ratio=1, overflow="fold")
    table.add_column("Points", justify="right", no_wrap=True)
    for label, detail, points, source in breakdown(score):
        text = Text(detail)
        if show_sources and source:
            text.append(f"\n{source}", style="dim")
        if label in {"Subtotal", "Total"}:
            table.add_section()
            table.add_row(label, text, points, style="bold cyan")
        else:
            tone = "red" if points.startswith("-") else "green" if points.startswith("+") else ""
            table.add_row(label, text, styled(points, tone))
    return table
