# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical evidence → Rich4 tables, with TLS chains displayed last member first."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

from rich import box
from rich.console import Group
from rich.table import Table
from rich.text import Text

from qureddy.output.index import in_wire_order
from qureddy.output.rich4.domain import dns_findings
from qureddy.output.rich4.email_domain import email_findings
from qureddy.output.rich4.index import semantic_ref, short_identifier
from qureddy.output.rich4.styles import (
    coverage_style,
    observation_style,
    protocol_style,
    readiness_style,
    severity_style,
    styled,
    value,
)
from qureddy.output.tls13_suites import suite_attempt_view, tls13_suite_rows

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.models import Evidence, Finding, ScanResult
    from qureddy.output.index import RenderIndex

from qureddy.scanners.common.rollup import SEVERITY_ORDER

_EXPANDED_EVIDENCE_VERBOSITY = 2
_OBSERVATION_SECTIONS = (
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


def field_table(title: str, rows: Iterable[tuple[str | Text, object | None]]) -> Table:
    """Render a single-object panel with the shared Field/Value grammar."""
    table = Table(title=title, title_style="bold cyan", box=box.SIMPLE_HEAD, pad_edge=False)
    table.add_column("Field", style="bold cyan", no_wrap=True)
    table.add_column("Value", overflow="fold")
    for name, item in rows:
        table.add_row(name, styled(item))
    return table


def wallet_summary_table(result: ScanResult) -> Table | None:
    """Render wallet facts whose meaning is account state, not negotiation."""
    if result.scan.scanner_name != "wallet":
        return None
    return field_table(
        "Wallet",
        (
            ("subject", result.target.subject),
            ("script", _wallet_finding(result, "script.type", "account.kind")),
            ("key_published", _wallet_finding(result, "key.published")),
            ("balance", _wallet_finding(result, "balance")),
        ),
    )


def _wallet_finding(result: ScanResult, *finding_types: str) -> object:
    """Return the value portion of the first matching wallet finding title."""
    for finding_type in finding_types:
        finding = next(
            (item for item in result.findings if item.finding_type == finding_type), None
        )
        if finding is not None:
            _, _, finding_value = finding.title.partition(": ")
            return finding_value or "—"
    return "—"


def coverage_table(receipts: tuple[CoverageReceipt, ...]) -> Table | None:
    """Selected canonical coverage receipts → one collector row per observation."""
    if not receipts:
        return None
    columns = ("Collector", "Runtime", "Scope", "State", "Failure", "Reason")
    timed = any(receipt.duration_ms is not None for receipt in receipts)
    table = _record_table("Collectors", (*columns, "ms") if timed else columns)
    for receipt in receipts:
        table.add_row(
            receipt.collector,
            value(receipt.runtime),
            receipt.scope,
            styled(receipt.state, coverage_style(receipt.state)),
            value(receipt.failure_category),
            value(receipt.reason),
            *((value(receipt.duration_ms),) if timed else ()),
        )
    return table


def observation_table(index: RenderIndex, *, verbosity: int = 0) -> Group:
    """Render evidence by state, summarizing noisy inventories by default."""
    panels: list[Text | Table] = []
    observations = tuple(map(suite_attempt_view, index.result.evidence))
    for section_label, groups in _OBSERVATION_SECTIONS:
        section_panels = _observation_section(
            observations, index.result.target.scheme, groups, verbosity
        )
        if section_panels:
            panels.append(Text(section_label, style=_section_style(section_label)))
            panels.extend(section_panels)
    return Group(*panels)


def _suite_label(name: str, identifiers: Sequence[str], group: str | None) -> str:
    """Keep the full IANA name on one line at the 80-column report width."""
    details = [item for item in identifiers if item != name]
    if group:
        details.append(group)
    return name + ("\n" + " · ".join(details) if details else "")


def tls13_suite_table(result: ScanResult) -> Table | None:
    """Render explicit TLS 1.3 suite-sweep rows from canonical evidence."""
    rows = tls13_suite_rows(result)
    if not rows:
        return None
    profile = value(rows[0]["probe_identity"])
    role = value(rows[0]["probe_role"])
    table = _record_table(
        f"TLS 1.3 ciphersuites · profile={profile} · role={role}",
        ("State", "Ciphersuite", "Evidence ID"),
    )
    for row in rows:
        suite = _suite_label(row["name"], row["iana_identifiers"], row["negotiated_group"])
        evidence = short_identifier(row["evidence_id"])
        evidence += f"\n{value(row['runtime'])} · attempt {value(row['attempt_number'])}"
        if witness := row.get("negotiated_evidence_id"):
            evidence += f"\nNegotiated in\n{short_identifier(witness)}"
        table.add_row(row["state"], suite, evidence)
    return table


def _observation_section(
    observations: tuple[Evidence, ...],
    scheme: str,
    groups: tuple[tuple[str, tuple[str, ...], str], ...],
    verbosity: int,
) -> list[Text | Table]:
    """Build the populated state panels for one observation section."""
    panels: list[Text | Table] = []
    for label, states, style_state in groups:
        records = tuple(
            item
            for item in observations
            if item.observation_type.value in states
            and (
                scheme not in {"email", "dns"}
                or any((item.algorithm, item.cipher_suite, item.negotiated_group))
            )
        )
        if not records:
            continue
        show_rows = any(
            (
                scheme == "ike",
                verbosity >= _EXPANDED_EVIDENCE_VERBOSITY,
                style_state in {"negotiated", "observed"},
            )
        )
        table = _observation_table(records) if show_rows else _observation_summary(records)
        suffix = "" if show_rows else f" ({len(records)} records; use -vv for rows)"
        panels.extend((Text(f"{label}{suffix}", style=observation_style(style_state)), table))
    return panels


def _section_style(section_label: str) -> str:
    """Color the two top-level observation sections."""
    return "bold cyan" if section_label == "Observed cryptography" else "bold yellow"


def _observation_table(records: tuple[Evidence, ...]) -> Table:
    """Render one observation-state partition; its heading names the state."""
    if all(item.ike_exchange_mode is not None for item in records):
        return _ike_observations(records)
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


def _ike_observations(records: tuple[Evidence, ...]) -> Table:
    """Keep each response and its NOTIFY or transform under the same exchange mode."""
    table = _record_table("", ("Mode", "Probe", "Confidence", "Observation", "NIST"))
    table.collapse_padding = True
    for item in records:
        detail = Text(item.evidence_type)
        if item.algorithm:
            detail.append(f"\n{item.algorithm}")
        detail.append(f"\n{short_identifier(item.id)}", style="dim")
        table.add_row(
            f"{value(item.ike_exchange_mode)}\n{value(item.transport)}",
            value(item.probe_state),
            value(item.confidence),
            detail,
            value(item.nist_quantum_security_level),
        )
    return table


def _observation_summary(records: tuple[Evidence, ...]) -> Table:
    """Render compact counts for offered and unavailable evidence partitions."""
    table = _record_table("", ("Runtime", "Protocol", "Algorithms", "Records"))
    groups: dict[tuple[str, str], set[str]] = {}
    record_counts: dict[tuple[str, str], int] = {}
    for item in records:
        key = (item.runtime or "—", item.protocol_version or item.protocol)
        algorithm = item.algorithm or item.cipher_suite or item.negotiated_group or "—"
        groups.setdefault(key, set()).add(algorithm)
        record_counts[key] = record_counts.get(key, 0) + 1
    for (runtime, protocol), algorithms in sorted(groups.items()):
        table.add_row(
            runtime,
            protocol,
            _compact_algorithms(algorithms),
            str(record_counts[(runtime, protocol)]),
        )
    return table


def _compact_algorithms(algorithms: set[str]) -> str:
    """Keep the summary useful without reproducing the full cipher inventory."""
    ordered = sorted(algorithms)
    visible = ordered[:3]
    if len(ordered) > len(visible):
        visible.append(f"+{len(ordered) - len(visible)} more")
    return ", ".join(visible)


def finding_table(
    index: RenderIndex, findings: Sequence[Finding] | None = None, *, detail: bool = False
) -> Table:
    """Render selected findings in severity order without deduplication."""
    selected = findings if findings is not None else index.result.findings
    ordered = sorted(
        selected,
        key=lambda item: (-SEVERITY_ORDER[item.severity], item.id),
    )
    if index.result.target.scheme == "email":
        return email_findings(index, ordered, detail=detail)
    if index.result.target.scheme == "dns" and not detail:
        return dns_findings(ordered)
    fields = ("Severity", "Protocol", "Runtime", "NIST", "CWE", "Rule", "Crypto")
    table = _record_table("Findings", (*fields, "Evidence", "Finding ID", "Title"))
    for item in ordered:
        table.add_row(
            styled(item.severity, severity_style(item.severity)),
            item.protocol_version or item.protocol,
            value(item.runtime),
            value(item.nist_quantum_security_level),
            ", ".join(item.cwe_ids) if item.cwe_ids else "—",
            item.rule_id,
            value(item.algorithm or item.negotiated_group),
            ", ".join(short_identifier(ref) for ref in item.evidence_ids),
            short_identifier(item.id),
            item.title,
            style=severity_style(item.severity),
        )
    return table


def certificate_panel(result: ScanResult) -> Table | Group | None:
    """Show the last presented CA first, keeping the wire position visible."""
    rows = [(e, c) for e in in_wire_order(result).evidence if (c := e.certificate) is not None]
    if not rows:
        return None
    first = rows[0][1]
    if first.chain is None:
        return _certificate_table(*rows[0], "Certificate")
    return Group(
        Text(f"Root {first.chain.root_status}"),
        *(
            _certificate_table(e, c, f"Certificate chain[{c.chain.wire_index}]")
            for e, c in reversed(rows)
            if c.chain is not None
        ),
    )


def _certificate_table(evidence: Evidence, cert: CertificateDetails, title: str) -> Table:
    """Render the certificate from the same evidence as its findings."""
    public_key = cert.public_key_algorithm or "—"
    if cert.public_key_bits is not None and public_key != "—":
        public_key = f"{public_key} ({cert.public_key_bits} bits)"
    return field_table(
        title,
        (
            ("evidence_id", short_identifier(evidence.id)),
            ("runtime", evidence.runtime),
            ("critical SAN", cert.san_identity) if cert.san_identity else ("subject", cert.subject),
            ("issuer", cert.issuer),
            ("valid_from", cert.not_valid_before),
            ("valid_until", cert.not_valid_after),
            ("serial", cert.serial_number),
            ("signature", cert.signature_algorithm),
            ("public_key", public_key),
            ("key_bits", cert.public_key_bits),
            ("self_signed", cert.is_self_signed),
        ),
    )


def evidence_details(index: RenderIndex) -> Group:
    """Render verbose evidence fields and full provenance links."""
    panels = [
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
                *(
                    (
                        ("mode", item.ike_exchange_mode),
                        ("probe_state", item.probe_state),
                        ("confidence", item.confidence),
                    )
                    if item.ike_exchange_mode
                    else ()
                ),
                ("notes", " | ".join(item.notes) if item.notes else None),
            ),
        )
        for item in map(suite_attempt_view, index.result.evidence)
    ]
    return Group(*panels)


def finding_details(findings: Sequence[Finding]) -> Group:
    """Render verbose finding descriptions, remediation, and full hashes."""
    panels = [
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
        for item in sorted(findings, key=lambda finding: finding.id)
    ]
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
