# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Compact Rich projection of the canonical cryptographic evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.table import Table

from qureddy.core.models import ObservationType, ProbeRole
from qureddy.output.console._evidence import _pick_evidence

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, RuntimeDependency, ScanResult


_POSITIVE_OBSERVATIONS = frozenset(
    {
        ObservationType.OBSERVED,
        ObservationType.OFFERED,
        ObservationType.NEGOTIATED,
    }
)


def cryptographic_inventory_table(result: ScanResult) -> Table | None:
    """Render a high-signal view over existing Evidence records.

    Rich is intentionally a summary projection. JSON and CBOM retain the full
    evidence records and their IDs; this table shows the conclusions and
    coverage counts that an operator needs during a terminal scan.
    """
    if result.scan.scanner_name not in {"tls", "ssh", "ike"}:
        return None

    table = Table(
        title="Cryptographic inventory",
        title_style="bold",
        title_justify="left",
        show_header=True,
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
        padding=(0, 0),
    )
    table.add_column("Surface", no_wrap=True)
    table.add_column("Result", no_wrap=False, overflow="fold")
    table.add_column("Runtime", no_wrap=False, overflow="fold")

    rows = _inventory_summary(result)
    if not rows:
        table.add_row("—", "No positive cryptographic evidence", "unknown")
        return table
    for surface, value, runtime in rows:
        table.add_row(surface, value, runtime)
    return table


def _inventory_summary(result: ScanResult) -> list[tuple[str, str, str]]:
    """Group existing evidence into the operator-facing inventory summary."""
    rows: list[tuple[str, str, str]] = []
    role_labels = (
        (ProbeRole.HYBRID_READINESS, "Hybrid negotiated"),
        (ProbeRole.PURE_PQ_COVERAGE, "PQC coverage"),
        (ProbeRole.CLASSICAL_CONTROL, "Classical fallback"),
    )
    for role, label in role_labels:
        if role is ProbeRole.PURE_PQ_COVERAGE:
            selected = [
                evidence
                for evidence in result.evidence
                if evidence.probe_role is role
                and evidence.observation_type is ObservationType.NEGOTIATED
                and evidence.negotiated_group
            ]
        else:
            evidence = _pick_evidence(result, role=role)
            selected = (
                [evidence]
                if evidence is not None and evidence.observation_type is ObservationType.NEGOTIATED
                else []
            )
        for evidence in selected:
            if not evidence.negotiated_group:
                continue
            value = evidence.negotiated_group
            if role is not ProbeRole.PURE_PQ_COVERAGE and evidence.cipher_suite:
                value = f"{value} · {evidence.cipher_suite}"
            rows.append((label, _protocol_value(evidence, value), _runtime(result, evidence)))

    rows.extend(_legacy_summary(result))

    certificate_evidence = next(
        (evidence for evidence in result.evidence if evidence.certificate is not None),
        None,
    )
    if certificate_evidence is not None and certificate_evidence.certificate is not None:
        certificate = certificate_evidence.certificate
        public_key = certificate.public_key_algorithm or "unknown"
        if certificate.public_key_bits is not None:
            public_key = f"{public_key} ({certificate.public_key_bits} bits)"
        rows.append(
            (
                "Certificate",
                f"{certificate.signature_algorithm} · {public_key}",
                _runtime(result, certificate_evidence),
            )
        )
    return rows


def _legacy_summary(result: ScanResult) -> list[tuple[str, str, str]]:
    """Summarize accepted legacy protocols once, with runtime coverage below."""
    grouped: dict[str, tuple[list[str], dict[str, int]]] = {}
    for evidence in result.evidence:
        if evidence.observation_type not in _POSITIVE_OBSERVATIONS:
            continue
        if evidence.evidence_type not in {"tls.legacy.protocol", "tls.legacy.cipher"}:
            continue
        runtime = _runtime(result, evidence)
        protocols, cipher_counts = grouped.setdefault(runtime, ([], {}))
        version = evidence.protocol_version
        if not version:
            continue
        if evidence.evidence_type == "tls.legacy.protocol":
            if version not in protocols:
                protocols.append(version)
        else:
            cipher_counts[version] = cipher_counts.get(version, 0) + 1

    if not grouped:
        return []

    protocols = list(
        dict.fromkeys(
            version
            for runtime_protocols, cipher_counts in grouped.values()
            for version in (*runtime_protocols, *cipher_counts)
        )
    )
    runtime_lines = []
    for runtime, (runtime_protocols, cipher_counts) in grouped.items():
        versions = [
            *runtime_protocols,
            *(version for version in cipher_counts if version not in runtime_protocols),
        ]
        coverage = " · ".join(
            (
                f"{version}: {cipher_counts[version]} suites"
                if version in cipher_counts
                else f"{version}: offered"
            )
            for version in versions
        )
        runtime_lines.append(f"{runtime}: {coverage}")

    return [("Legacy protocol exposure", " · ".join(protocols), "\n".join(runtime_lines))]


def _protocol_value(evidence: Evidence, value: str) -> str:
    return f"{evidence.protocol_version} · {value}" if evidence.protocol_version else value


def _runtime(result: ScanResult, evidence: Evidence) -> str:
    if evidence.runtime:
        return evidence.runtime
    if evidence.probe_result is not None:
        executable = evidence.probe_result.command.executable
        for dependency in result.dependencies:
            if dependency.path == executable:
                return _dependency_label(dependency)
    return "unknown"


def _dependency_label(dependency: RuntimeDependency) -> str:
    return f"{dependency.name}/{dependency.version}" if dependency.version else dependency.name
