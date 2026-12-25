# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Project reported DNS response states for any subject with DNS evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table
from rich.text import Text

from qureddy.output.rich4.styles import severity_style

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def domain_table(title: str, domain: str) -> Table:
    """Use a consistent domain heading for observations and policy findings."""
    return Table(
        title=Text(f"{title} · {domain}"),
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )


def dns_observations(result: ScanResult, *, detail: bool) -> Table:
    """Present provider-reported DNSSEC status without claiming local chain validation."""
    table = domain_table("DNS observations", result.target.host)
    table.add_column("Owner", overflow="fold")
    table.add_column("Type")
    table.add_column("Response")
    table.add_column("Reported DNSSEC")
    # A resolver diagnostic can accompany an indeterminate verdict. Keep both visible.
    alerts = {
        ref: item.severity
        for item in result.findings
        if item.protocol == "dns"
        for ref in item.evidence_ids
    }
    for evidence in result.evidence:
        if row := evidence.dns:
            name = Text(row.name)
            if severity := alerts.get(evidence.id):
                name.append(f"\n{severity.value.title()} finding", style=severity_style(severity))
            if detail:
                name.append(f"\n{row.source} · {row.observed_at.isoformat()}", style="dim")
            table.add_row(name, row.rrtype, row.status, row.dnssec)
    return table
