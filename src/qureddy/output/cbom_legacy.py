# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Legacy TLS cipher crypto-asset emission for the CBOM (#303).

The legacy sweep (legacy_probe.py) records the ciphers a target accepts on TLS 1.0/1.1/1.2.
Those used to live only as free text in an evidence notes blob; this module emits each as a
first-class ``cryptographic-asset`` component so the CBOM inventories the weak/legacy cipher
surface for compliance consumers. Classification is a fact of the cipher name (primitive +
classical strength + known-weak marker); the verdict property is algorithm-intrinsic.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.asset_verdicts import legacy_cipher_verdict
from qureddy.output.cbom_assets import (
    add_algorithm_assets,
    verdict_pairs,
)
from qureddy.output.cbom_cipher import (
    cipher_algorithm_properties,
    decompose_cipher_suite,
    hash_algorithm_properties,
)
from qureddy.output.cbom_components import (
    _suite_key_exchange_properties_for_result,
    signature_algorithm_properties,
)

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
    refs: dict[str, str] = {}
    for role, properties, extra in (
        (
            "key_exchange",
            lambda name: _suite_key_exchange_properties_for_result(name, result),
            None,
        ),
        ("authentication", signature_algorithm_properties, None),
        ("cipher", cipher_algorithm_properties, _legacy_cipher_verdict),
        ("digest", hash_algorithm_properties, None),
    ):
        refs.update(
            add_algorithm_assets(
                bom,
                result,
                provides_edges,
                select=_select_legacy_role(role),
                algorithm_properties=properties,
                extra_properties=extra,
            )
        )
    refs.update(
        add_algorithm_assets(
            bom,
            result,
            provides_edges,
            select=_opaque_legacy_suite,
            algorithm_properties=cipher_algorithm_properties,
            extra_properties=_legacy_cipher_verdict,
        )
    )
    return refs


def _legacy_suite_name(evidence: Evidence) -> str | None:
    if evidence.evidence_type != LEGACY_CIPHER_EVIDENCE_TYPE:
        return None
    return evidence.cipher_suite or evidence.negotiated_group


def _legacy_suite_part(evidence: Evidence, role: str) -> str | None:
    suite = _legacy_suite_name(evidence)
    if suite is None:
        return None
    parts = decompose_cipher_suite(suite)
    return parts.for_role(role) if parts is not None else None


def _select_legacy_role(role: str) -> Callable[[Evidence], str | None]:
    """Return a typed selector for one decomposed legacy-suite role."""
    return lambda evidence: _legacy_suite_part(evidence, role)


def _opaque_legacy_suite(evidence: Evidence) -> str | None:
    suite = _legacy_suite_name(evidence)
    if suite is None or decompose_cipher_suite(suite) is not None:
        return None
    return suite
