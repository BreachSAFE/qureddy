# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS observations → owner, publication, response and reported DNSSEC columns."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table
from rich.text import Text

from qureddy.output.rich4.styles import severity_style, styled

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.dns import DNSObservation
    from qureddy.core.dns_caa import CAAProjection
    from qureddy.core.models import Finding, ScanResult


def domain_table(title: str, domain: str) -> Table:
    """Use a consistent domain heading for observations and policy findings."""
    return Table(
        title=Text(f"{title} · {domain}"),
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )


def _publication_details(name: Text, row: DNSObservation) -> None:
    """Report redacted publication fields without inferring an issuer decision."""
    if control := row.publication:
        label = control.control.replace("_", "-").upper()
        name.append(f"\n{label} · {control.state}")
    for key in row.keys:
        name.append(f"\n{key.algorithm_name} · key {key.key_tag} · flags {key.flags}")
        name.append(f"\nSHA-256 {key.fingerprint_sha256}", style="dim")
    for ds in row.delegations:
        name.append(f"\nKey {ds.key_tag} · digest type {ds.digest_type} · {ds.digest}")
    for sig in row.details:
        if sig.signer:
            name.append(f"\n{sig.signer} · {sig.algorithm_name} · key {sig.key_tag}")
            name.append(f"\nRRSIG expires {sig.expiration.isoformat()}", style="dim")
    if row.caa:
        _caa_details(name, row.caa)


def _caa_details(name: Text, caa: CAAProjection) -> None:
    if caa.malformed:
        name.append("\nMalformed CAA data", style="yellow")
    if caa.unknown_critical:
        name.append("\nUnknown critical CAA tag", style="yellow")
    for tag, names in (("issue", caa.issue), ("issuewild", caa.issuewild)):
        if names is not None:
            issuers = ", ".join(names) or "no issuer listed"
            name.append(f"\n{tag} · {issuers}")
    if caa.iodef_schemes:
        name.append(f"\niodef schemes · {', '.join(caa.iodef_schemes)}")


def dns_findings(findings: Sequence[Finding]) -> Table:
    """Leave room for the DNS owner and observation at the standard terminal width."""
    table = Table("Severity", "Rule", "Observation", box=box.SIMPLE_HEAD, pad_edge=False)
    for item in findings:
        table.add_row(
            styled(item.severity, severity_style(item.severity)), item.rule_id, Text(item.title)
        )
    return table


def _dnssec_verdict(row: DNSObservation, *, live: bool) -> Text:
    verdict = Text(row.dnssec)
    if live and row.status != "error":
        verdict.stylize(
            {"secure": "green", "insecure": "yellow", "bogus": "red"}.get(row.dnssec, "")
        )
    return verdict


def dns_observations(result: ScanResult, *, detail: bool) -> Table:
    """Present provider-reported DNSSEC status without claiming local chain validation."""
    table = domain_table("DNS observations", result.target.host)
    table.add_column("Owner", overflow="fold")
    table.add_column("Type")
    table.add_column("Response")
    table.add_column("Reported DNSSEC")
    live = any(receipt.collector == "DNS" for receipt in result.coverage)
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
                _publication_details(name, row)
                name.append(f"\n{row.source} · {row.observed_at.isoformat()}", style="dim")
            verdict = _dnssec_verdict(row, live=live)
            table.add_row(name, row.rrtype, row.status, verdict)
    return table


def _association_table(domain: str, *, detail: bool) -> Table:
    """Keep the owner and the three wire fields visible in narrow terminals."""
    table = domain_table("TLSA publication", domain)
    table.add_column("Owner", overflow="fold")
    table.add_column("Usage")
    table.add_column("Selector")
    table.add_column("Matching")
    table.add_column("Digest" if detail else "Digest prefix", overflow="fold", max_width=16)
    return table


def tlsa_publication(result: ScanResult, *, detail: bool) -> Table | None:
    """Project TLSA publication independently of trust and any peer certificate check."""
    usage = {0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}
    selectors = {0: "Cert", 1: "SPKI"}
    table = _association_table(result.target.host, detail=detail)
    for evidence in result.evidence:
        if not (row := evidence.dns):
            continue
        for item in row.tlsa:
            digest = item.association_digest
            table.add_row(
                Text(row.name),
                f"{item.usage} {usage.get(item.usage, 'other')}",
                f"{item.selector} {selectors.get(item.selector, 'other')}",
                f"{item.matching_type} {item.hash_algorithm}",
                digest if detail else f"{digest[:12]}…",
            )
    return table if table.row_count else None
