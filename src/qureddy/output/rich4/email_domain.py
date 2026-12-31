# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Mail findings → summary rows alongside the signature and provider panels."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.text import Text

from qureddy.output.rich4.domain import domain_table
from qureddy.output.rich4.index import certificate_pem_heading
from qureddy.output.rich4.styles import severity_style, styled

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rich.table import Table

    from qureddy.core.models import Finding
    from qureddy.output.index import RenderIndex


def _finding_detail(index: RenderIndex, item: Finding, *, detail: bool) -> Text:
    description = Text(item.title, style="bold")
    # A rates-only report has its own panel even without a compliance
    # assessment. At -vvv every finding has a full description below.
    if not detail and item.dkim is None and item.rule_id != "email.postmaster":
        description.append(f"\n{item.description}", style="not bold")
    # The compact mail table has no separate evidence column.
    for ref in item.evidence_ids:
        cert = index.evidence[ref].certificate
        if cert and cert.pem:
            description.append(f"\n{certificate_pem_heading(ref)}", style="cyan")
    return description


def email_findings(index: RenderIndex, findings: Sequence[Finding], *, detail: bool) -> Table:
    """Keep each control and its limitations together in one readable 80-column row."""
    table = domain_table("Email findings", index.result.target.host)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Assessment", overflow="fold")
    for item in findings:
        description = _finding_detail(index, item, detail=detail)
        table.add_row(styled(item.severity, severity_style(item.severity)), description)
    return table
