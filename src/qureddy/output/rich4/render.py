# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ScanResult → assessment → observations and findings → run → certificate PEMs."""

from __future__ import annotations

import os
import re
import sys
from collections import Counter
from typing import IO, TYPE_CHECKING

from rich.console import Console
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from qureddy._branding import HEADER
from qureddy.core.coverage import CoverageState
from qureddy.core.quscore import QuScoreResult
from qureddy.core.target_models import is_file_target
from qureddy.output.index import RenderIndex, build_index, in_wire_order
from qureddy.output.rich4.assessment import print_outcome
from qureddy.output.rich4.commands import commands_table
from qureddy.output.rich4.domain import dns_observations, tlsa_publication
from qureddy.output.rich4.email import email_tables
from qureddy.output.rich4.errors import errors_table
from qureddy.output.rich4.index import certificate_pem_heading
from qureddy.output.rich4.tables import (
    certificate_panel,
    coverage_table,
    evidence_details,
    field_table,
    finding_details,
    finding_table,
    observation_table,
    tls13_suite_table,
    wallet_summary_table,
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
    tls_panel = isinstance(result.summary.quscore, QuScoreResult)
    if not tls_panel:
        console.print(Rule(Text(f"QuReddy Rich4: {result.target.locator}")))
        _print_identity(console, index)
    print_outcome(console, result, verbosity=verbosity)
    if tls_panel:
        _print_identity(console, index)
    if stream is not None:
        _print_saved_legacy_warning(console, result.coverage)
    _print_observations(console, index, verbosity)
    shown_findings = _filter_by_min_severity(result.findings, min_severity)
    # A DNS inventory can have observations alone. Preserve the count when a filter hides rows.
    show_empty = result.target.scheme != "dns"
    if result.findings or show_empty:
        count = f"Findings (showing {len(shown_findings)} of {len(result.findings)})"
        console.print(Text(count, style="bold cyan"))
    if shown_findings or show_empty:
        detail = verbosity >= _FULL_DETAIL_VERBOSITY
        console.print(finding_table(index, findings=shown_findings, detail=detail))
    _print_run_details(console, index, verbosity, shown_findings)
    _print_certificate_pems(console, result)


_FULL_DETAIL_VERBOSITY = 3


def _print_certificate_pems(console: Console, result: ScanResult) -> None:
    """Keep each occurrence in capture order, even when the chain table shows the CA first."""
    for row in in_wire_order(result).evidence:
        cert = row.certificate
        if cert is None or not cert.pem:
            continue
        console.print(Text(certificate_pem_heading(row.id), style="bold cyan"))
        # Keep the full ID and the copyable PEM outside Rich's fixed-width tables.
        console.print(Text(row.id), soft_wrap=True)
        console.print(Text(cert.pem.rstrip("\r\n")), soft_wrap=True)


def _print_observations(console: Console, index: RenderIndex, verbosity: int) -> None:
    """Use the same coverage and observations for the summary and detailed views."""
    result = index.result
    detail = verbosity >= _FULL_DETAIL_VERBOSITY
    _print_coverage(console, result, detail=detail)
    if any(item.dns is not None for item in result.evidence):
        console.print(dns_observations(result, detail=detail))
        _print_optional_table(console, tlsa_publication(result, detail=detail))
    for table in email_tables(result, detail=detail):
        console.print(table)
    _print_optional_table(console, _ike_sessions(result))
    _print_optional_table(console, _installed_ike(result))
    _print_optional_table(console, wallet_summary_table(result))
    console.print(observation_table(index, verbosity=verbosity))
    _print_optional_table(console, tls13_suite_table(result))
    certificate = certificate_panel(result)
    if certificate is not None:
        console.print(certificate)


def legacy_coverage_warning(*, skipped: bool) -> str:
    """Explain the same coverage limit in terminal diagnostics and saved Rich reports."""
    consequence = "RC4/3DES/DES/EXPORT coverage is incomplete"
    if skipped:
        return f"legacy OpenSSL compatibility-cipher coverage was skipped by request; {consequence}"
    return (
        f"OpenSSL 1.0.2u compatibility-cipher coverage was unavailable; {consequence}. "
        "Provision the managed legacy runtime or set QUREDDY_LEGACY_OPENSSL"
    )


def _print_saved_legacy_warning(console: Console, receipts: tuple[CoverageReceipt, ...]) -> None:
    """Keep the coverage limit with saved reports that travel separately from stderr."""
    for row in receipts:
        if (
            row.collector == "tls.legacy_cipher_sweep"
            and row.scope == "runtime"
            and row.state == CoverageState.NOT_RUN
            and row.reason in ("runtime_unavailable", "skipped_by_request")
        ):
            message = legacy_coverage_warning(skipped=row.reason == "skipped_by_request")
            console.print(Text(message, style="yellow"))
            return


def _print_coverage(console: Console, result: ScanResult, *, detail: bool) -> None:
    """Keep absent import scopes visible without repeating the same empty columns."""
    if detail or result.target.scheme != "email":
        _print_optional_table(console, coverage_table(result.coverage))
        return

    # Keep failures and other collectors visible even when their state is NOT_RUN.
    shown, absent = [], []
    for row in result.coverage:
        if (
            row.state == CoverageState.NOT_RUN
            and row.failure_category is None
            and row.collector in {"import", "Postmaster v2"}
        ):
            absent.append(row.scope)
        else:
            shown.append(row)
    _print_optional_table(console, coverage_table(tuple(shown)))
    if absent:
        if not shown:
            console.print(Text("Collectors", style="bold cyan"))
        console.print(_missing_scopes(absent))


def _missing_scopes(absent: list[str]) -> Text:
    """Summarize repeated scopes in a batch. Keep per-run IDs in the full ledger."""
    counts = Counter(re.sub(r" \([a-f0-9]{32}\)$", "", scope) for scope in absent)
    names = [f"{scope} ({n})" if n > 1 else scope for scope, n in counts.items()]
    return Text(f"{len(absent)} not run · {', '.join(names)}. Use -vvv for details.")


def _print_run_details(
    console: Console, index: RenderIndex, verbosity: int, shown_findings: tuple[Finding, ...]
) -> None:
    """Keep traceability between the assessment explanation and the raw evidence."""
    detail = verbosity >= _FULL_DETAIL_VERBOSITY
    if detail:
        _print_interpretation(console, index)
    _print_traceability(console, index, verbosity)
    if detail:
        console.print(evidence_details(index))
        console.print(finding_details(shown_findings))
        _print_optional_table(console, commands_table(index.result))
    _print_optional_table(console, errors_table(index.result))
    console.print(_run_table(index, verbosity))


def _packet_counts(inbound: int | None, outbound: int | None) -> str:
    """An omitted counter differs from an observed zero."""
    return " / ".join("?" if count is None else str(count) for count in (inbound, outbound))


def _installed_ike(result: ScanResult) -> Table | None:
    """Show local state independently of the current discovery status."""
    table = Table(title="Installed on this client · strongSwan", show_lines=True, expand=True)
    for label in ("Version", "IKE selection", "ESP selection", "Packets in / out"):
        table.add_column(label, overflow="fold")
    for row in result.evidence:
        if session := row.ike_installed:
            table.add_row(
                row.protocol_version,
                session.ike_proposal.replace("/", " / "),
                session.esp_proposal.replace("/", " / "),
                _packet_counts(session.packets_in, session.packets_out),
            )
    return table if table.row_count else None


def _ike_sessions(result: ScanResult) -> Table | None:
    """Keep peer authentication and ESP alongside the IKE exchange that set them up."""
    sessions = [row for row in result.evidence if row.ike_session]
    if not sessions:
        return None
    table = Table(title="strongSwan · established Child SAs", show_lines=True, expand=True)
    for label in ("Exchange", "Peer authentication", "IKE proposal", "ESP proposal"):
        table.add_column(label, overflow="fold")
    for row in sessions:
        session = row.ike_session
        if session and row.ike_exchange_mode:
            table.add_row(
                row.ike_exchange_mode.value,
                session.peer_authentication,
                session.ike_proposal.replace("/", " / "),
                session.esp_proposal.replace("/", " / "),
            )
    return table


def _print_optional_table(console: Console, table: Table | None) -> None:
    """Print a table when its canonical source has rows."""
    if table is not None:
        console.print(table)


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
    target = result.target
    identity = () if is_file_target(target) else (("host", target.host),)
    # A connection reported in evidence cannot give a portless subject an endpoint.
    endpoint = (
        ()
        if target.port is None
        else (
            ("port", target.port),
            ("sni", target.sni),
            ("subject", target.subject),
        )
    )
    console.print(
        field_table(
            "Scan identity",
            (
                ("scan_id", result.scan.scan_id),
                ("locator", target.locator),
                *identity,
                *endpoint,
                ("scheme", target.scheme),
                *target.transport_fields().items(),
                ("asset_ids", " | ".join(index.assets)),
            ),
        )
    )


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
    dependency_text = " | ".join(
        _dependency_text(item, result.coverage, verbosity) for item in result.dependencies
    )
    duration = result.scan.duration_ms
    seconds = (
        duration / 1000
        if duration is not None
        else (result.scan.completed_at - result.scan.started_at).total_seconds()
    )
    provenance = result.scan.provenance
    return field_table(
        "Run",
        (
            ("schema", result.schema_version),
            ("status", result.scan.status),
            ("scanner", f"{result.scan.scanner_name} {result.scan.scanner_version}"),
            ("started", result.scan.started_at),
            ("completed", result.scan.completed_at),
            ("duration", f"{seconds:.3f}s"),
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


def _dependency_text(
    dependency: RuntimeDependency,
    coverage: tuple[CoverageReceipt, ...],
    verbosity: int,
) -> str:
    """Render dependency identity and reveal its local path only at ``-vvv``."""
    label = _dependency_label(dependency, coverage)
    if verbosity < _FULL_DETAIL_VERBOSITY:
        return label
    return f"{label} ({dependency.path or 'path unavailable'})"


def _dependency_label(
    dependency: RuntimeDependency,
    coverage: tuple[CoverageReceipt, ...],
) -> str:
    """Render the safe dependency label without exposing its local path."""
    name = dependency.name
    runtime_receipt = next(
        (item for item in coverage if item.runtime == name and item.scope == "runtime"),
        None,
    )
    if runtime_receipt is not None and runtime_receipt.state.value == "not_run":
        reason = runtime_receipt.reason or "not_run"
        label = f"{name}/not-run ({reason})"
    elif dependency.version:
        label = f"{name}/{dependency.version}"
    elif dependency.failure_category is not None:
        label = f"{name}/unavailable ({dependency.failure_category.value})"
    else:
        label = f"{name}/unavailable"
    return label


if TYPE_CHECKING:
    from qureddy.core.coverage import CoverageReceipt
    from qureddy.core.models import Finding, RuntimeDependency, ScanResult, Severity
