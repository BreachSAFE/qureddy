# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Legacy TLS cipher crypto-asset emission for the CBOM (#303).

The legacy sweep (legacy_probe.py) records the ciphers a target accepts on TLS 1.0/1.1/1.2.
Those used to live only as free text in an evidence notes blob; this module emits each as a
first-class ``cryptographic-asset`` component so the CBOM inventories the weak/legacy cipher
surface for compliance consumers. Classification is a fact of the cipher name (primitive +
classical strength + known-weak marker); the verdict property is algorithm-intrinsic.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.asset_verdicts import legacy_cipher_verdict
from qureddy.output.cbom_assets import verdict_pairs
from qureddy.output.cbom_components import add_cipher_suite_components

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, ScanResult

LEGACY_CIPHER_EVIDENCE_TYPE = "tls.legacy.cipher"


def _legacy_cipher_verdict(name: str) -> list[Property]:
    """Algorithm-intrinsic verdict properties for a legacy cipher.

    Only classical weakness belongs on a symmetric asset. A symmetric
    ``nistQuantumSecurityLevel=0`` is an algorithm fact, not an asymmetric
    PQC verdict; attaching ``quantum_vulnerable`` here creates the
    contradictory policy input tracked in #1246.
    """
    verdict = legacy_cipher_verdict(name)
    if verdict is None:
        return []
    readiness, severity = verdict
    pairs = verdict_pairs(readiness.value, severity.value)
    return [Property(name=prop_name, value=value) for prop_name, value in pairs]


def add_legacy_cipher_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> dict[str, str]:
    """Emit constituent assets for each accepted legacy TLS suite (#303/#806)."""
    return add_cipher_suite_components(
        bom,
        result,
        provides_edges,
        suite_name=_legacy_suite_name,
        cipher_verdict=_legacy_cipher_verdict,
    )


def _legacy_suite_name(evidence: Evidence) -> str | None:
    if evidence.evidence_type != LEGACY_CIPHER_EVIDENCE_TYPE:
        return None
    return evidence.cipher_suite or evidence.negotiated_group
