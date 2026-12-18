# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Compact Rich projection of the canonical cryptographic evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich import box
from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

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


def cryptographic_inventory_table(result: ScanResult) -> Group | None:
    """Render a high-signal view over existing Evidence records.

    Rich is intentionally a summary projection. JSON and CBOM retain the full
    evidence records and their IDs; this table shows the conclusions and
    coverage counts that an operator needs during a terminal scan.
    """
    if result.scan.scanner_name not in {"tls", "ssh", "ike"}:
        return None

    rows = _inventory_summary(result)
    if not rows:
        return Group(
            Text("Cryptographic inventory", style="bold"),
            _inventory_table((("—", "—", (("status", "No positive cryptographic evidence"),)),)),
        )

    grouped: dict[str, list[tuple[str, str, tuple[tuple[str, str], ...]]]] = {}
    for row in rows:
        runtime = dict(row[2]).get("runtime", "unknown")
        grouped.setdefault(runtime, []).append(row)

    renderables: list[RenderableType] = [Text("Cryptographic inventory", style="bold")]
    for runtime, runtime_rows in grouped.items():
        renderables.extend(
            (
                Text(f"Runtime: {runtime}", style="bold cyan"),
                _inventory_table(tuple(runtime_rows)),
            )
        )
    return Group(*renderables)


def coverage_table(result: ScanResult) -> Group | None:
    """Render collector coverage so partial lanes cannot look complete."""
    if not result.coverage:
        return None
    table = Table(show_header=True, header_style="bold cyan", box=box.SIMPLE_HEAD, pad_edge=False)
    for column in ("Collector", "Runtime", "Scope", "State", "Reason"):
        table.add_column(column, no_wrap=column != "Reason")
    for receipt in result.coverage:
        table.add_row(
            receipt.collector,
            receipt.runtime or "—",
            receipt.scope,
            receipt.state.value,
            receipt.reason or "—",
        )
    return Group(Text("Collector coverage", style="bold"), table)


def _inventory_table(
    rows: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...],
) -> Table:
    """Render one runtime's inventory rows without repeating the runtime field."""
    table = Table(
        show_header=True,
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        pad_edge=False,
        padding=(0, 0),
    )
    table.add_column("Ref", no_wrap=True)
    table.add_column("Surface", no_wrap=True)
    table.add_column("Field", no_wrap=True)
    table.add_column("Value", no_wrap=False, overflow="fold")

    for ref, surface, details in rows:
        visible_details = tuple((field, value) for field, value in details if field != "runtime")
        for index, (field, value) in enumerate(visible_details):
            table.add_row(
                ref if index == 0 else "",
                surface if index == 0 else "",
                field,
                value,
            )
    return table


def _inventory_summary(
    result: ScanResult,
) -> list[tuple[str, str, tuple[tuple[str, str], ...]]]:
    """Group existing evidence into the operator-facing inventory summary."""
    rows = _role_summary(result)
    rows.extend(_legacy_summary(result))
    certificate_row = _certificate_summary(result)
    if certificate_row is not None:
        rows.append(certificate_row)
    return rows


def _role_summary(result: ScanResult) -> list[tuple[str, str, tuple[tuple[str, str], ...]]]:
    """Summarize the key-exchange observations by probe role."""
    role_labels = (
        (ProbeRole.HYBRID_READINESS, "QU-NEGOTIATED", "Hybrid negotiated"),
        (ProbeRole.PURE_PQ_COVERAGE, "QU-PQC", "PQC coverage"),
        (ProbeRole.CLASSICAL_CONTROL, "QU-CLASSICAL-CONTROL", "Classical fallback"),
    )
    rows: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []
    for role, ref, surface in role_labels:
        rows.extend(_role_rows(result, role, ref, surface))
    return rows


def _role_rows(
    result: ScanResult,
    role: ProbeRole,
    ref: str,
    surface: str,
) -> list[tuple[str, str, tuple[tuple[str, str], ...]]]:
    """Render the selected negotiated evidence for one probe role."""
    return [
        (ref, surface, _role_details(result, role, evidence))
        for evidence in _role_evidence(result, role)
        if evidence.negotiated_group
    ]


def _role_evidence(result: ScanResult, role: ProbeRole) -> list[Evidence]:
    """Select negotiated evidence for a role, including every PQ coverage result."""
    if role is ProbeRole.PURE_PQ_COVERAGE:
        return [
            evidence
            for evidence in result.evidence
            if evidence.probe_role is role
            and evidence.observation_type is ObservationType.NEGOTIATED
            and evidence.negotiated_group
        ]
    evidence = _pick_evidence(result, role=role)
    if evidence is None or evidence.observation_type is not ObservationType.NEGOTIATED:
        return []
    return [evidence]


def _role_details(
    result: ScanResult, role: ProbeRole, evidence: Evidence
) -> tuple[tuple[str, str], ...]:
    """Return the visible fields for one negotiated role observation."""
    details = [
        ("protocol", evidence.protocol_version or evidence.protocol.upper()),
        ("key_exchange", evidence.negotiated_group or "unknown"),
    ]
    if role is not ProbeRole.PURE_PQ_COVERAGE and evidence.cipher_suite:
        details.append(("cipher_suite", evidence.cipher_suite))
    details.append(("runtime", _runtime(result, evidence)))
    return tuple(details)


def _certificate_summary(
    result: ScanResult,
) -> tuple[str, str, tuple[tuple[str, str], ...]] | None:
    """Summarize the first certificate observation, when one was collected."""
    certificate_evidence = next(
        (evidence for evidence in result.evidence if evidence.certificate is not None),
        None,
    )
    if certificate_evidence is None or certificate_evidence.certificate is None:
        return None
    certificate = certificate_evidence.certificate
    public_key = certificate.public_key_algorithm or "unknown"
    if certificate.public_key_bits is not None:
        public_key = f"{public_key} ({certificate.public_key_bits} bits)"
    return (
        "QU-CERTIFICATE",
        "Certificate",
        (
            ("signature_algorithm", certificate.signature_algorithm),
            ("public_key", public_key),
            ("runtime", _runtime(result, certificate_evidence)),
        ),
    )


def _legacy_summary(
    result: ScanResult,
) -> list[tuple[str, str, tuple[tuple[str, str], ...]]]:
    """Summarize legacy protocols once per runtime with labeled coverage fields."""
    grouped: dict[str, tuple[list[str], dict[str, int]]] = {}
    for evidence in _legacy_evidence(result):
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

    return _legacy_rows(grouped)


def _legacy_evidence(result: ScanResult) -> list[Evidence]:
    """Select positive legacy protocol and cipher evidence."""
    return [
        evidence
        for evidence in result.evidence
        if evidence.observation_type in _POSITIVE_OBSERVATIONS
        and evidence.evidence_type in {"tls.legacy.protocol", "tls.legacy.cipher"}
    ]


def _legacy_rows(
    grouped: dict[str, tuple[list[str], dict[str, int]]],
) -> list[tuple[str, str, tuple[tuple[str, str], ...]]]:
    """Render grouped legacy evidence into one row per runtime."""
    if not grouped:
        return []

    rows: list[tuple[str, str, tuple[tuple[str, str], ...]]] = []
    for runtime, (runtime_protocols, cipher_counts) in grouped.items():
        versions = [
            *runtime_protocols,
            *(version for version in cipher_counts if version not in runtime_protocols),
        ]
        details = [("protocols", " · ".join(versions))]
        if cipher_counts:
            details.append(
                (
                    "cipher_coverage",
                    " · ".join(f"{version}={cipher_counts[version]}" for version in cipher_counts),
                )
            )
        details.append(("runtime", runtime))
        rows.append((_legacy_ref(runtime), "Legacy protocols", tuple(details)))
    return rows


def _legacy_ref(runtime: str) -> str:
    if runtime.startswith("openssl-legacy/"):
        return "QU-OPENSSL-LEGACY"
    if runtime.startswith("openssl/"):
        return "QU-OPENSSL-MODERN"
    return "QU-OPENSSL-UNKNOWN"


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
