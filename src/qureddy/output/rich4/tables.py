# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rich4 table factories; domain decisions remain in ScanResult."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

from rich import box
from rich.console import Group
from rich.table import Table
from rich.text import Text

from qureddy.output.rich4.index import RenderIndex, semantic_ref, short_identifier
from qureddy.output.rich4.styles import (
    coverage_style,
    observation_style,
    protocol_style,
    readiness_style,
    severity_style,
    styled,
    value,
)

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, Finding, ScanResult

from qureddy.scanners.common.rollup import SEVERITY_ORDER


def field_table(title: str, rows: Iterable[tuple[str, object | None]]) -> Table:
    """Render a single-object panel with the shared Field/Value grammar."""
    table = Table(title=title, title_style="bold cyan", box=box.SIMPLE_HEAD, pad_edge=False)
    table.add_column("Field", style="bold cyan", no_wrap=True)
    table.add_column("Value", overflow="fold")
    for name, item in rows:
        table.add_row(name, styled(item))
    return table


def coverage_table(result: ScanResult) -> Table | None:
    """Render all canonical collector coverage receipts."""
    if not result.coverage:
        return None
    table = _record_table(
        "Collectors",
        ("Collector", "Runtime", "Scope", "State", "Failure", "Reason"),
    )
    for receipt in result.coverage:
        table.add_row(
            receipt.collector,
            value(receipt.runtime),
            receipt.scope,
            styled(receipt.state, coverage_style(receipt.state)),
            value(receipt.failure_category),
            value(receipt.reason),
        )
    return table


def observation_table(index: RenderIndex) -> Group:
    """Render evidence in state-specific subsections without duplicating state columns."""
    sections = (
        (
            "Observed cryptography",
            (
                ("Negotiated", ("negotiated",), "negotiated"),
                ("Offered", ("offered",), "offered"),
                ("Observed", ("observed",), "observed"),
                ("Inferred", ("inferred",), "inferred"),
            ),
        ),
        (
            "Not observed / unavailable",
            (
                ("Not offered", ("not_offered",), "not_offered"),
                ("Not testable", ("not_testable",), "not_testable"),
                ("No response", ("no_response",), "no_response"),
            ),
        ),
    )
    panels: list[Text | Table] = []
    for section_label, groups in sections:
        section_panels: list[Text | Table] = []
        for label, states, style_state in groups:
            records = tuple(
                item for item in index.result.evidence if item.observation_type.value in states
            )
            if records:
                section_panels.append(Text(label, style=observation_style(style_state)))
                section_panels.append(_observation_table(records))
        if section_panels:
            section_style = (
                "bold cyan" if section_label == "Observed cryptography" else "bold yellow"
            )
            panels.append(Text(section_label, style=section_style))
            panels.extend(section_panels)
    return Group(*panels)


def _observation_table(records: tuple[Evidence, ...]) -> Table:
    """Render one observation-state partition; its heading names the state."""
    table = _record_table(
        "",
        ("Evidence ID", "Surface", "Runtime", "Protocol", "Algorithm/Cipher", "NIST"),
    )
    for item in records:
        algorithm = item.algorithm or item.cipher_suite or item.negotiated_group
        surface = semantic_ref("", item.evidence_type, item.protocol)
        table.add_row(
            short_identifier(item.id),
            surface,
            value(item.runtime),
            styled(
                item.protocol_version or item.protocol,
                protocol_style(item.protocol_version or item.protocol),
            ),
            value(algorithm),
            value(item.nist_quantum_security_level),
        )
    return table


def finding_table(index: RenderIndex, findings: Sequence[Finding] | None = None) -> Table:
    """Render selected findings in severity order without deduplication."""
    table = _record_table(
        "Findings",
        (
            "Severity",
            "Protocol",
            "Runtime",
            "NIST",
            "CWE",
            "Rule",
            "Crypto",
            "Evidence",
            "Finding ID",
            "Title",
        ),
    )
    selected = findings if findings is not None else index.result.findings
    ordered = sorted(
        selected,
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.id),
    )
    for item in ordered:
        table.add_row(
            styled(item.severity, severity_style(item.severity)),
            styled(
                item.protocol_version or item.protocol,
                protocol_style(item.protocol_version or item.protocol),
            ),
            value(item.runtime),
            value(item.nist_quantum_security_level),
            ", ".join(item.cwe_ids) if item.cwe_ids else "—",
            item.rule_id,
            value(item.algorithm or item.negotiated_group),
            ", ".join(short_identifier(ref) for ref in item.evidence_ids),
            short_identifier(item.id),
            item.title,
        )
    return table


def certificate_panel(result: ScanResult) -> Table | None:
    """Render the first observed certificate as a Field/Value panel."""
    evidence = next((item for item in result.evidence if item.certificate is not None), None)
    if evidence is None or evidence.certificate is None:
        return None
    cert = evidence.certificate
    return field_table(
        "Certificate",
        (
            ("evidence_id", short_identifier(evidence.id)),
            ("runtime", evidence.runtime),
            ("subject", cert.subject),
            ("issuer", cert.issuer),
            ("valid_from", cert.not_valid_before),
            ("valid_until", cert.not_valid_after),
            ("serial", cert.serial_number),
            ("signature", cert.signature_algorithm),
            ("public_key", cert.public_key_algorithm),
            ("key_bits", cert.public_key_bits),
            ("self_signed", cert.is_self_signed),
        ),
    )


def evidence_details(index: RenderIndex) -> Group:
    """Render verbose evidence fields and full provenance links."""
    panels = []
    for item in index.result.evidence:
        panels.append(
            field_table(
                f"Evidence {item.id}",
                (
                    ("asset_id", item.asset_id),
                    ("source", item.source),
                    ("runtime", item.runtime),
                    ("protocol", item.protocol),
                    ("algorithm", item.algorithm),
                    ("cipher_suite", item.cipher_suite),
                    ("primitive", item.primitive),
                    ("parameter_set", item.parameter_set_identifier),
                    ("nist", item.nist_quantum_security_level),
                    ("classical_bits", item.classical_security_level),
                    ("oid", item.oid),
                    ("classification", item.classification_status),
                    ("state", item.observation_type),
                    ("notes", " | ".join(item.notes) if item.notes else None),
                ),
            )
        )
    return Group(*panels)


def finding_details(index: RenderIndex) -> Group:
    """Render verbose finding descriptions, remediation, and full hashes."""
    panels = []
    for item in sorted(index.result.findings, key=lambda finding: finding.id):
        panels.append(
            field_table(
                f"Finding {item.id}",
                (
                    ("finding_hash", item.finding_hash),
                    ("asset_id", item.asset_id),
                    ("evidence_ids", ", ".join(item.evidence_ids)),
                    ("rule", item.rule_id),
                    ("severity", styled(item.severity, severity_style(item.severity))),
                    ("readiness", styled(item.readiness, readiness_style(item.readiness))),
                    ("runtime", item.runtime),
                    ("protocol", item.protocol_version or item.protocol),
                    ("algorithm", item.algorithm or item.negotiated_group),
                    ("nist", item.nist_quantum_security_level),
                    ("classical_bits", item.classical_security_level),
                    ("oid", item.oid),
                    ("confidence", item.confidence),
                    ("description", item.description),
                    ("remediation", item.remediation),
                    ("references", " | ".join(item.references) if item.references else None),
                    ("cvss", item.cvss_metrics),
                ),
            )
        )
    return Group(*panels)


def _record_table(title: str, columns: tuple[str, ...]) -> Table:
    """Create the shared repeated-record table grammar."""
    table = Table(
        title=title,
        title_style="bold cyan",
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )
    for column in columns:
        table.add_column(
            column,
            no_wrap=False,
            max_width=_COLUMN_WIDTHS.get(column),
            overflow="fold",
        )
    return table


_COLUMN_WIDTHS: dict[str, int] = {
    "Severity": 9,
    "Protocol": 10,
    "Collector": 14,
    "Runtime": 18,
    "NIST": 5,
    "CWE": 12,
    "Rule": 22,
    "Crypto": 24,
    "Evidence": 24,
    "Evidence ID": 30,
    "Finding ID": 30,
    "Title": 34,
    "Algorithm/Cipher": 24,
    "State": 14,
    "Failure": 20,
    "Reason": 28,
}
