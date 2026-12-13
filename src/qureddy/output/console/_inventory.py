# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Rich projection of the cryptographic evidence inventory.

This is deliberately a presentation projection, not another crypto classifier.
The scanner and evidence builders remain the source of truth; this module only
selects the already-normalized fields that are useful in a human inventory.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from rich import box
from rich.table import Table

from qureddy.core.models import Evidence, ObservationType

if TYPE_CHECKING:
    from qureddy.core.models import RuntimeDependency, ScanResult


_POSITIVE_OBSERVATIONS = frozenset(
    {
        ObservationType.OBSERVED,
        ObservationType.OFFERED,
        ObservationType.NEGOTIATED,
    }
)


@dataclass(frozen=True, slots=True)
class InventoryRow:
    """One stable, traceable row projected from canonical evidence."""

    purpose: str
    asset: str
    protocol: str
    observation: str
    runtime: str
    evidence_ids: tuple[str, ...]


def cryptographic_inventory_table(result: ScanResult) -> Table | None:
    """Render observed crypto facts without reclassifying or decomposing them.

    Runtime is inherited from evidence when present. Older/current probe
    evidence that predates runtime attribution falls back to the dependency
    captured on the same ``ScanResult``. Exact suite and algorithm names are
    retained; no cipher-string parser is used here.
    """
    if result.scan.scanner_name not in {"tls", "ssh", "ike"}:
        return None

    rows = _inventory_rows(result)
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
    table.add_column("Purpose", no_wrap=True)
    table.add_column("Asset", no_wrap=False, overflow="fold")
    table.add_column("Protocol", no_wrap=True)
    table.add_column("Observation", no_wrap=True)
    table.add_column("Runtime / Evidence", no_wrap=False, overflow="fold")

    if not rows:
        table.add_row("—", "No positive cryptographic evidence", "—", "—", "unknown")
        return table

    for row in rows:
        source = ", ".join(row.evidence_ids)
        table.add_row(
            row.purpose,
            row.asset,
            row.protocol,
            row.observation,
            f"{row.runtime}\n{source}",
        )
    return table


def _inventory_rows(result: ScanResult) -> tuple[InventoryRow, ...]:
    fallback_runtime = _fallback_runtime(result.dependencies)
    merged: dict[tuple[str, str, str, str, str], InventoryRow] = {}
    for evidence in result.evidence:
        if evidence.observation_type not in _POSITIVE_OBSERVATIONS:
            continue
        runtime = evidence.runtime or _runtime_for_probe(evidence, result.dependencies)
        runtime = runtime or fallback_runtime
        protocol = evidence.protocol_version or evidence.protocol.upper()
        for purpose, asset in _facts_for_evidence(evidence):
            key = (
                purpose,
                asset,
                protocol,
                evidence.observation_type.value,
                runtime,
            )
            current = merged.get(key)
            if current is None:
                merged[key] = InventoryRow(
                    purpose=purpose,
                    asset=asset,
                    protocol=protocol,
                    observation=evidence.observation_type.value,
                    runtime=runtime,
                    evidence_ids=(evidence.id,),
                )
            elif evidence.id not in current.evidence_ids:
                merged[key] = InventoryRow(
                    purpose=current.purpose,
                    asset=current.asset,
                    protocol=current.protocol,
                    observation=current.observation,
                    runtime=current.runtime,
                    evidence_ids=(*current.evidence_ids, evidence.id),
                )
    return tuple(merged.values())


def _facts_for_evidence(evidence: Evidence) -> tuple[tuple[str, str], ...]:
    """Select facts already carried by evidence, preserving their exact names."""
    facts: list[tuple[str, str]] = []
    if evidence.protocol_version:
        facts.append(("protocol", evidence.protocol_version))
    if evidence.cipher_suite:
        facts.append(("cipher suite", evidence.cipher_suite))
    # Legacy cipher evidence reuses ``negotiated_group`` as a stable cipher
    # identifier. It is not a key-exchange observation when it equals the
    # suite; do not turn that compatibility field into a second classification.
    if evidence.negotiated_group and evidence.negotiated_group != evidence.cipher_suite:
        facts.append(("key exchange", evidence.negotiated_group))
    if evidence.algorithm and evidence.algorithm != evidence.negotiated_group:
        facts.append((_algorithm_purpose(evidence), evidence.algorithm))

    certificate = evidence.certificate_record
    if certificate is not None and certificate.public_key_algorithm:
        key = certificate.public_key_algorithm
        if certificate.public_key_bits is not None:
            key = f"{key} ({certificate.public_key_bits} bits)"
        facts.append(("certificate key", key))
    return tuple(facts)


def _algorithm_purpose(evidence: Evidence) -> str:
    if evidence.evidence_type == "tls.cert.signature":
        return "certificate signature"
    primitive = (evidence.primitive or "").lower()
    purpose_by_primitive = {
        **dict.fromkeys(("kem", "key-agree", "key_agreement", "pke"), "key exchange"),
        **dict.fromkeys(("ae", "aead"), "encryption/AEAD"),
        **dict.fromkeys(("hash", "mac"), "digest/MAC"),
        **dict.fromkeys(("signature", "sig"), "signature"),
    }
    return purpose_by_primitive.get(primitive, "algorithm")


def _runtime_for_probe(
    evidence: Evidence, dependencies: tuple[RuntimeDependency, ...]
) -> str | None:
    executable = evidence.probe_result.command.executable if evidence.probe_result else None
    if executable:
        for dependency in dependencies:
            if dependency.path == executable:
                return _dependency_label(dependency)
    return None


def _fallback_runtime(dependencies: tuple[RuntimeDependency, ...]) -> str:
    return _dependency_label(dependencies[0]) if dependencies else "unknown"


def _dependency_label(dependency: RuntimeDependency) -> str:
    if dependency.version:
        return f"{dependency.name}/{dependency.version}"
    return dependency.name or "unknown"
