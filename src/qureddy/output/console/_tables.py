# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""The certificate, scan-details, findings, and run-details tables.

    ScanResult
      └─ ScanSummary
           ├─ NIST category rollup
           ├─ compact posture projection
           ├─ protocol facts
           └─ finding and run metadata
                ├─ Rich certificate table
                └─ Rich scan-details table (rule ID + optional CWE)

This module renders the canonical result model. It does not reclassify
algorithms or infer peer behavior from probe failures; those decisions belong
to the shared classifier and evidence layers.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from qureddy.core.cwe import cwe_info_for_id
from qureddy.core.models import FailureCategory, OpenSSLDependency, ProbeRole, Readiness
from qureddy.core.pqc import is_hybrid_pq
from qureddy.output._styles import (
    BODY_TEXT,
    style_capability,
    style_group,
    style_path,
    style_severity,
    styled_or_dash,
)
from qureddy.output.console._evidence import (
    _SEVERITY_ORDER,
    _first_cipher_suite,
    _first_protocol_version,
    _pick_evidence,
    _style_probe_status,
)

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, Finding, ScanResult, ScanSummary


def _field_value_table(title: str) -> Table:
    """A two-column Field/Value table shared by the scan-details and run-details blocks."""
    table = Table(
        title=title,
        title_style="bold",
        title_justify="left",
        show_header=True,
        header_style="bold cyan",
        show_lines=False,
        box=box.SIMPLE_HEAD,
        pad_edge=False,
    )
    table.add_column("Field", style="bold cyan", no_wrap=True)
    table.add_column("Value", style=BODY_TEXT)
    return table


def _summary_posture(summary: ScanSummary) -> Text:
    """Map the canonical readiness result to the compact Rich posture label."""
    labels = {
        Readiness.QUANTUM_SAFE: ("PROTECTED", "bold green"),
        Readiness.TRANSITIONAL_HYBRID: ("PROTECTED", "bold green"),
        Readiness.QUANTUM_VULNERABLE: ("CLASSICAL", "yellow"),
        Readiness.CLASSICALLY_WEAK: ("WEAK", "bold red"),
    }
    label, style = labels.get(summary.readiness, ("UNKNOWN", "dim"))
    return Text(label, style=style)


def _summary_table(result: ScanResult) -> Table:
    table = _field_value_table("Scan details")

    summary = result.summary
    scan = result.scan

    table.add_row("schema_version", Text(result.schema_version))
    table.add_row("status", Text(scan.status))
    _add_nist_summary_rows(table, summary)
    if summary.interpretation is not None:
        _add_interpretation_rows(table, summary)
        table.add_row("posture", _summary_posture(summary))
    if scan.scanner_name == "ssh":
        # SSH has no TLS-style forced hybrid/classical probes or cipher suite;
        # show the KEX/host-key algorithms actually observed instead.
        table.add_row("ssh_kex_offered", _style_ssh_kex(result))
        table.add_row("ssh_host_keys_offered", _style_ssh_hostkeys(result))
    elif scan.scanner_name == "wallet":
        # A wallet scan negotiates nothing, so the TLS probe rows would read as
        # dashes. The account examined and whether its key is published are the
        # facts this scanner measures.
        table.add_row("subject", Text(result.target.subject or "-"))
        table.add_row("script", _style_wallet_finding(result, "script.type", "account.kind"))
        table.add_row("key_published", _style_wallet_finding(result, "key.published"))
        table.add_row("balance", _style_wallet_finding(result, "balance"))
    else:
        hybrid_evidence = _pick_evidence(result, role=ProbeRole.HYBRID_READINESS)
        classical_evidence = _pick_evidence(result, role=ProbeRole.CLASSICAL_CONTROL)
        table.add_row("protocol", styled_or_dash(_first_protocol_version(result.evidence)))
        table.add_row("cipher_suite", styled_or_dash(_first_cipher_suite(result.evidence)))
        if result.target.starttls_mode is not None:
            table.add_row("starttls_mode", Text(result.target.starttls_mode.value))
        table.add_row("hybrid_probe", _style_probe_status(hybrid_evidence))
        table.add_row("classical_probe", _style_probe_status(classical_evidence))
    table.add_row("findings", Text(str(summary.finding_count)))
    table.add_row("attempts", Text(str(scan.total_attempts)))
    if summary.failure_category is not None:
        table.add_row(
            "failure_category",
            Text(summary.failure_category.value, style="red"),
        )
    return table


def _add_nist_summary_rows(table: Table, summary: ScanSummary) -> None:
    """Add aggregate NIST categories and the highest product signal."""
    levels = summary.nist_quantum_security_levels
    table.add_row(
        "nist_levels",
        Text(", ".join(str(level) for level in levels) if levels is not None else "—"),
    )
    maximum = summary.nist_quantum_security_level_max
    table.add_row("nist_max", Text(str(maximum) if maximum is not None else "—"))


def _add_interpretation_rows(table: Table, summary: ScanSummary) -> None:
    """Expose canonical posture values without making consumers parse prose."""
    interpretation = summary.interpretation
    if interpretation is None:
        return
    axes = interpretation.axes
    table.add_row("readiness", Text(summary.readiness.value))
    table.add_row("hndl_exposure", Text(interpretation.hndl_exposure.value))
    table.add_row("pqc_support", Text(axes.pqc_support.value))
    table.add_row("key_exchange", Text(axes.key_exchange.value))
    table.add_row("downgrade_resistance", Text(axes.downgrade_resistance.value))
    table.add_row("authentication", Text(axes.authentication.value))
    table.add_row("protocol_hygiene", Text(axes.protocol_hygiene.value))


def _certificate_table(result: ScanResult) -> Table | None:
    """Render parsed certificate facts in their own evidence-focused section."""
    certificate = next((e.certificate for e in result.evidence if e.certificate is not None), None)
    if certificate is None:
        return None
    table = _field_value_table("Certificate")
    table.add_row("subject", Text(certificate.subject))
    table.add_row("issuer", Text(certificate.issuer))
    table.add_row("valid_from", styled_or_dash(certificate.not_valid_before))
    table.add_row("valid_until", styled_or_dash(certificate.not_valid_after))
    table.add_row("serial", Text(certificate.serial_number))
    table.add_row("signature", Text(certificate.signature_algorithm))
    public_key = certificate.public_key_algorithm or "unknown"
    if certificate.public_key_bits is not None:
        public_key = f"{public_key} ({certificate.public_key_bits} bits)"
    table.add_row("public_key", Text(public_key))
    if certificate.is_self_signed is not False:
        table.add_row(
            "self_signed",
            styled_or_dash(
                None
                if certificate.is_self_signed is None
                else str(certificate.is_self_signed).lower()
            ),
        )
    return table


def _execution_table(result: ScanResult) -> Table:
    """Render the one execution fact that earns space in normal Rich output."""
    duration = (result.scan.completed_at - result.scan.started_at).total_seconds()
    table = _field_value_table("Execution")
    table.add_row("duration", Text(f"{duration:.1f}s"))
    if result.target.starttls_mode is not None:
        table.add_row("starttls_mode", Text(result.target.starttls_mode.value))
    if result.summary.failure_category is not None:
        table.add_row(
            "failure_category",
            Text(result.summary.failure_category.value, style="red"),
        )
    if any(
        isinstance(dependency, OpenSSLDependency)
        and dependency.name == "openssl-legacy"
        and dependency.failure_category is FailureCategory.LOCAL_OPENSSL_MISSING
        for dependency in result.dependencies
    ):
        table.add_row(
            "legacy_coverage",
            Text(
                "INCOMPLETE — OpenSSL 1.0.2u unavailable; RC4/3DES/DES/EXPORT not fully tested",
                style="bold yellow",
            ),
        )
    return table


def _run_details_table(result: ScanResult) -> Table:
    """Render scan execution metadata in the same form as scan details."""
    duration = (result.scan.completed_at - result.scan.started_at).total_seconds()
    completed = result.scan.completed_at.isoformat(timespec="seconds").replace("+00:00", "Z")
    started = result.scan.started_at.isoformat(timespec="seconds").replace("+00:00", "Z")
    table = _field_value_table("Run details")
    table.add_row("scan_id", Text(result.scan.scan_id))
    table.add_row("scanner", Text(result.scan.scanner_name))
    table.add_row("version", Text(result.scan.scanner_version))
    table.add_row("started", Text(started))
    table.add_row("completed", Text(completed))
    table.add_row("duration", Text(f"{duration:.1f}s"))
    for dep in result.dependencies:
        table.add_row(f"{dep.name}_path", style_path(dep))
        table.add_row(f"{dep.name}_version", styled_or_dash(dep.version))
        if isinstance(dep, OpenSSLDependency):
            table.add_row(f"{dep.name}_hybrid_support", style_capability(dep))
            if (
                dep.name == "openssl-legacy"
                and dep.failure_category is FailureCategory.LOCAL_OPENSSL_MISSING
            ):
                table.add_row(
                    "legacy_coverage",
                    Text(
                        "INCOMPLETE — OpenSSL 1.0.2u unavailable; RC4/3DES/DES/EXPORT not fully tested",
                        style="bold yellow",
                    ),
                )
    return table


def _style_wallet_finding(result: ScanResult, *finding_types: str) -> Text:
    """Render the value of the first wallet finding matching any given type.

    A wallet finding's title is "name: value", so the value follows the first
    colon. Bitcoin reports script.type where Ethereum reports account.kind, so a
    caller passes both and the first present one wins.
    """
    for finding_type in finding_types:
        for finding in result.findings:
            if finding.finding_type == finding_type:
                _, _, value = finding.title.partition(": ")
                colour = "yellow" if finding.readiness is Readiness.QUANTUM_VULNERABLE else None
                if value == "not tested":
                    colour = "bright_black"
                return Text(value or "-", style=colour or "")
    return Text("-")


def _style_ssh_kex(result: ScanResult) -> Text:
    """Summarize the SSH key-exchange evidence for the scan-details table."""
    for ev in result.evidence:
        if ev.evidence_type == "ssh.kex" and ev.negotiated_group:
            group = ev.negotiated_group
            if is_hybrid_pq(group):
                out = Text("PQ hybrid ", style="green")
                out.append(style_group(group))
                return out
            return style_group(group)
    return Text("classical only", style="yellow")


def _style_ssh_hostkeys(result: ScanResult) -> Text:
    """Summarize SSH host-key posture (weak vs classical) for the table.

    Every offered host key is now recorded as ssh.hostkey evidence (so the CBOM can
    inventory it), so the weak signal comes from the finding, not the evidence type.
    """
    if any(f.rule_id == "ssh.hostkey.weak" for f in result.findings):
        return Text("weak algorithm offered", style="bold red")
    return Text("classical", style="dim")


def _findings_table(
    result: ScanResult,
    *,
    findings: tuple[Finding, ...] | None = None,
) -> Group:
    """Findings table.

    Keep the human table compact while retaining the fields that distinguish
    observed crypto: severity, stable rule ID, protocol, group, algorithm, and CWE.
    The full readiness enum remains in JSON and the scan-details block.

    ``findings`` overrides which findings are rendered (used by the
    ``--min-severity`` display filter, issue #133); it defaults to every
    finding on ``result``.
    """
    rows = _deduplicate_findings_for_rich(result.findings if findings is None else findings)
    if not rows:
        return Group(Text("Findings", style="bold"), _findings_runtime_table(result, ()))

    groups: dict[str, list[Finding]] = {}
    for finding in rows:
        groups.setdefault(_finding_runtime(result, finding), []).append(finding)

    renderables: list[RenderableType] = [Text("Findings", style="bold")]
    for runtime, runtime_findings in groups.items():
        renderables.extend(
            (
                Text(f"Runtime: {runtime}", style="bold cyan"),
                _findings_runtime_table(
                    result,
                    tuple(
                        sorted(runtime_findings, key=lambda item: _SEVERITY_ORDER[item.severity])
                    ),
                ),
            )
        )
    return Group(*renderables)


def _finding_runtime(result: ScanResult, finding: Finding) -> str:
    """Inherit runtime from the evidence linked to a finding for Rich grouping."""
    if finding.runtime:
        return finding.runtime
    runtimes: list[str] = []
    evidence_by_id = {evidence.id: evidence for evidence in result.evidence}
    for evidence_id in finding.evidence_ids:
        evidence = evidence_by_id.get(evidence_id)
        if evidence is None:
            continue
        runtime = evidence.runtime
        if runtime is None and evidence.probe_result is not None:
            runtime = next(
                (
                    f"{dependency.name}/{dependency.version}"
                    if dependency.version
                    else dependency.name
                    for dependency in result.dependencies
                    if dependency.path == evidence.probe_result.command.executable
                ),
                None,
            )
        if runtime and runtime not in runtimes:
            runtimes.append(runtime)
    return ", ".join(runtimes) or "unavailable"


def _findings_runtime_table(result: ScanResult, findings: tuple[Finding, ...]) -> Table:
    """Render one runtime's findings with stable identity fields unmerged."""
    table = Table(
        show_header=True,
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
        padding=(0, 0),
    )
    table.add_column("Protocol", no_wrap=True, width=8)
    table.add_column("Severity", no_wrap=True, width=8)
    table.add_column("Finding ID", no_wrap=True, width=22)
    table.add_column("Rule / details", no_wrap=False, overflow="fold")

    if not findings:
        table.add_row("—", "—", "No findings", "—")
        return table

    for finding in findings:
        details = Text(finding.rule_id)
        details.append("\nCrypto: ")
        details.append(_finding_crypto_detail(finding, result.evidence))
        details.append("\nCWE: ")
        details.append(_cwe_text(finding))
        details.append(f"\nFinding: {finding.title}")
        table.add_row(
            finding.protocol_version or finding.protocol.upper(),
            style_severity(finding.severity),
            finding.id,
            details,
        )
    return table


def _cwe_text(finding: Finding) -> Text:
    """Render stable CWE IDs with conservative human-readable names."""
    if not finding.cwe_ids:
        return Text("—", style="dim")
    labels = []
    for cwe_id in finding.cwe_ids:
        info = cwe_info_for_id(cwe_id)
        labels.append(f"{cwe_id}\n{info.name}" if info is not None else cwe_id)
    return Text("\n".join(labels), style="dim")


def _deduplicate_findings_for_rich(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    """Collapse identical semantic risks while retaining runtime provenance."""
    grouped: dict[tuple[object, ...], Finding] = {}
    runtimes: dict[tuple[object, ...], list[str]] = {}
    for finding in findings:
        key = (
            finding.finding_type,
            finding.rule_id,
            finding.protocol,
            finding.protocol_version,
            finding.algorithm,
            finding.negotiated_group,
            finding.primitive,
            finding.parameter_set_identifier,
            finding.key_size,
            finding.oid,
        )
        current = grouped.get(key)
        if current is None or _SEVERITY_ORDER[finding.severity] < _SEVERITY_ORDER[current.severity]:
            grouped[key] = finding
        if finding.runtime and finding.runtime not in runtimes.setdefault(key, []):
            runtimes[key].append(finding.runtime)
    return tuple(
        finding.model_copy(update={"runtime": ", ".join(runtimes[key])})
        if runtimes.get(key)
        else finding
        for key, finding in grouped.items()
    )


def _finding_crypto_detail(finding: Finding, evidence: tuple[Evidence, ...] = ()) -> Text:
    """Render direct and linked-evidence crypto names without duplication."""
    names = _finding_crypto_values(finding, evidence)
    if not names:
        return Text("—", style="dim")
    if (
        finding.negotiated_group
        and finding.algorithm
        and finding.algorithm != finding.negotiated_group
    ):
        return Text(f"{finding.negotiated_group} / {finding.algorithm}")
    return Text(", ".join(names))


def _finding_crypto_values(
    finding: Finding, evidence: tuple[Evidence, ...] = ()
) -> tuple[str, ...]:
    """Return the stable crypto names used for grouping and display."""
    return tuple(
        dict.fromkeys(
            value
            for value in (
                finding.negotiated_group,
                finding.algorithm,
                *(record.algorithm for record in evidence if record.id in finding.evidence_ids),
            )
            if value
        )
    )
