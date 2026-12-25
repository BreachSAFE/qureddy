# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS snapshot → reported state. Filtered findings → sanitized explanations.

DNS publication cannot substitute for a negotiated exchange. Keep the policy
conclusions from the scanner and leave full identity links in the detailed view.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table
from rich.text import Text

from qureddy.output.rich4.styles import severity_style, styled

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.models import Finding, ScanResult


def _table(title: str, domain: str) -> Table:
    return Table(
        title=Text(f"{title} · {domain}"),
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )


def dns_observations(result: ScanResult, *, detail: bool) -> Table:
    """Present provider-reported DNSSEC status without claiming local chain validation."""
    table = _table("DNS observations", result.target.host)
    table.add_column("Owner", overflow="fold")
    table.add_column("Type")
    table.add_column("Response")
    table.add_column("Reported DNSSEC")
    for evidence in result.evidence:
        if row := evidence.dns:
            name = Text(row.name)
            if detail:
                name.append(f"\n{row.source} · {row.observed_at.isoformat()}", style="dim")
            table.add_row(name, row.rrtype, row.status, row.dnssec)
    return table


def email_findings(result: ScanResult, findings: Sequence[Finding], *, detail: bool) -> Table:
    """Keep each control and its limitations together in one readable 80-column row."""
    table = _table("Email findings", result.target.host)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Assessment", overflow="fold")
    for item in findings:
        description = Text(item.title, style="bold")
        # Signature and provider summaries have their own panels. At -vvv each
        # visible finding receives a dedicated section with the full description.
        if not detail and item.dkim is None and item.postmaster is None:
            description.append(f"\n{item.description}", style="not bold")
        table.add_row(styled(item.severity, severity_style(item.severity)), description)
    return table
