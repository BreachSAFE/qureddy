# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Project reported DNS response states for any subject with DNS evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table
from rich.text import Text

from qureddy.core.target_models import DNSDomainTarget

if TYPE_CHECKING:
    from qureddy.core.dns import DNSObservation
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


def _provenance(row: DNSObservation, *, show_ttl: bool) -> str:
    """A zero lifetime is meaningful, while an omitted TTL is unknown."""
    source = f"{row.source} · {row.observed_at.isoformat()}"
    if not show_ttl:
        return source
    ttl = "—" if row.ttl is None else f"{row.ttl}s"
    return f"{source}\nTTL {ttl}"


def dns_observations(result: ScanResult, *, detail: bool) -> Table:
    """Present provider-reported DNSSEC status without claiming local chain validation."""
    table = domain_table("DNS observations", result.target.host)
    table.add_column("Owner", overflow="fold")
    table.add_column("Type")
    table.add_column("Response")
    table.add_column("Reported DNSSEC")
    snapshot = isinstance(result.target, DNSDomainTarget)
    for evidence in result.evidence:
        if row := evidence.dns:
            name = Text(row.name)
            if (
                snapshot
                and evidence.protocol == "dns"
                and evidence.evidence_type == f"dns.{row.rrtype.lower()}"
            ):
                # The producer owns record parsing and redaction. Never interpret notes or markup.
                for metadata in row.details:
                    name.append(f"\n{metadata.display()}")
            if detail:
                name.append(f"\n{_provenance(row, show_ttl=snapshot)}", style="dim")
            table.add_row(name, row.rrtype, row.status, row.dnssec)
    return table
