# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""SSH offers -> evidence records -> findings linked to the relevant records."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog.builtin import ssh_transport_component
from qureddy.core.ids import new_id
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    Finding,
    ObservationType,
    Readiness,
    Severity,
)
from qureddy.scanners.ssh import classify

if TYPE_CHECKING:
    from collections.abc import Iterable


def ssh_offered_evidence(
    asset: Asset,
    *,
    evidence_type: str,
    notes: tuple[str, ...],
    name: str | None = None,
) -> Evidence:
    """Build one OFFERED SSH evidence record from the KEXINIT probe."""
    profile = classify.classify_offered_algorithm(evidence_type, name) if name else None
    transport = ssh_transport_component(evidence_type, name) if name else None
    return Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type=evidence_type,
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.ssh.probe",
        protocol="ssh",
        protocol_version="2.0",
        algorithm=name,
        oid=transport[1].oid if transport else None,
        primitive=profile.primitive if profile is not None else None,
        parameter_set_identifier=(
            profile.parameter_set_identifier if profile is not None else None
        ),
        nist_quantum_security_level=(
            profile.nist_quantum_security_level if profile is not None else None
        ),
        notes=notes,
    )


def ssh_weak_finding(
    asset: Asset,
    *,
    rule_id: str,
    finding_type: str,
    title: str,
    description: str,
    evidence_ids: tuple[str, ...],
) -> Finding:
    """Build the shared shape for weak SSH algorithm findings."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=evidence_ids,
        rule_id=rule_id,
        finding_type=finding_type,
        title=title,
        description=description,
        severity=Severity.MEDIUM,
        readiness=Readiness.CLASSICALLY_WEAK,
        confidence=Confidence.HIGH,
        protocol="ssh",
    )


def collect_weak_observations(
    asset: Asset,
    rows: Iterable[tuple[Evidence, bool]],
    *,
    rule_id: str,
    title_prefix: str,
    description: str,
) -> tuple[list[Evidence], Finding | None]:
    """Keep all named offers in order and link only the rows flagged by the caller."""
    evidence: list[Evidence] = []
    linked: list[Evidence] = []
    for record, is_weak in rows:
        evidence.append(record)
        if is_weak:
            linked.append(record)
    if not linked:
        return evidence, None
    # The title and links must retain the same order, including repeated offers.
    names = ", ".join(row.algorithm for row in linked if row.algorithm is not None)
    finding = ssh_weak_finding(
        asset,
        rule_id=rule_id,
        finding_type=rule_id,
        title=f"{title_prefix} ({names})",
        description=description,
        evidence_ids=tuple(row.id for row in linked),
    )
    return evidence, finding


def weak_kex_finding_from_evidence(
    asset: Asset,
    algorithms: tuple[str, ...],
    evidence_by_group: dict[str, Evidence],
) -> Finding | None:
    """Build the weak KEX finding referencing existing evidence records (#1518).

    Instead of creating duplicate evidence for weak exchanges, this references
    the canonical `ssh.kex` evidence already created by `_kex_observations`.
    """
    weak = classify.weak_kex(algorithms)
    if not weak:
        return None
    # Deduplicate weak algorithms to avoid repeated evidence references.
    weak_unique = tuple(dict.fromkeys(weak))
    # Link to existing evidence IDs rather than creating new ssh.kex.weak records.
    evidence_ids = tuple(
        evidence_by_group[name].id for name in weak_unique if name in evidence_by_group
    )
    if not evidence_ids:
        return None
    # Include per-algorithm weakness explanations in the description.
    weak_reasons = classify.weak_kex_reasons(algorithms)
    weak_reasons_unique = tuple(dict.fromkeys(weak_reasons))
    return ssh_weak_finding(
        asset,
        rule_id="ssh.kex.weak",
        finding_type="ssh.kex.weak",
        title=f"Weak SSH key-exchange algorithm offered ({', '.join(weak_unique)})",
        description=(
            "Deprecated key-exchange algorithms offered. Small (1024-bit) MODP groups "
            "and SHA-1 key-exchange hashes are disabled by default in modern OpenSSH. "
            f"Weak algorithms: {'; '.join(weak_reasons_unique)}."
        ),
        evidence_ids=evidence_ids,
    )


def terrapin_observation(
    asset: Asset,
    *,
    strict_kex: bool,
    ciphers: tuple[str, ...],
    macs: tuple[str, ...],
) -> tuple[Evidence, Finding]:
    """Report observable Terrapin posture without claiming exploitability."""
    strict = "present" if strict_kex else "absent"
    susceptible_modes = classify.terrapin_susceptible_modes(ciphers, macs)
    modes_text = ", ".join(susceptible_modes) or "none"
    evidence = ssh_offered_evidence(
        asset,
        evidence_type="ssh.terrapin",
        notes=(
            f"strict KEX marker: {strict}",
            f"Terrapin-susceptible offered modes: {modes_text}",
        ),
    )
    finding = Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id="ssh.terrapin.posture",
        finding_type="ssh.terrapin.posture",
        title="SSH Terrapin posture observed",
        description=(
            f"Strict KEX is {strict}; Terrapin-susceptible offered modes are recorded "
            f"as evidence ({modes_text}). This is an "
            "offered-capability fact, not a negotiated-exploitability verdict."
        ),
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
        protocol="ssh",
    )
    return evidence, finding
