# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Link an observed method to its catalog components without claiming standalone offers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.crypto import AlgorithmProperties, CryptoPrimitive

from qureddy.core.algorithm_profile import curve_strength
from qureddy.core.crypto_catalog.builtin import builtin_catalog
from qureddy.output.cbom_assets import (
    ALGORITHM_FUNCTIONS,
    add_algorithm_assets,
    add_algorithm_component,
    algorithm_ref,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from cyclonedx.model.bom import Bom

    from qureddy.core.crypto_catalog import AlgorithmSpec, Protocol
    from qureddy.core.models import Evidence, ScanResult


def _properties(algorithm: AlgorithmSpec) -> AlgorithmProperties:
    """Use the same classical strength and CycloneDX facts as standalone algorithms."""
    facts = algorithm.facts
    primitive = CryptoPrimitive(facts.primitive) if facts.primitive else CryptoPrimitive.UNKNOWN
    level = facts.nist_quantum_security_level
    if primitive is CryptoPrimitive.KEY_AGREE and level is None:
        level = 0
    return AlgorithmProperties(
        primitive=primitive,
        curve=facts.curve,
        classical_security_level=facts.classical_security_level or curve_strength(facts.curve),
        parameter_set_identifier=facts.parameter_set_identifier,
        nist_quantum_security_level=level,
        crypto_functions=list(ALGORITHM_FUNCTIONS.get(primitive.value, ())),
    )


def add_kex_assets(
    bom: Bom,
    result: ScanResult,
    provides_edges: dict[str, list[str]],
    *,
    protocol: Protocol,
    namespace: str,
    select: Callable[[Evidence], str | None],
    algorithm_properties: Callable[[str], AlgorithmProperties | None],
    extra_properties: Callable[[str], list[Property]] | None = None,
) -> dict[str, str]:
    """Keep roles on the parent. A shared child can play different roles in other methods."""
    children: dict[str, AlgorithmSpec] = {}
    edges: dict[str, list[str]] = {}

    def composition(name: str) -> list[Property]:
        properties = extra_properties(name) if extra_properties else []
        parts = builtin_catalog().resolve_components(protocol, namespace, name)
        if len(parts) <= 1:
            return properties
        for role, algorithm in parts:
            ref = algorithm_ref(algorithm.id)
            children[ref] = algorithm
            edges.setdefault(name, []).append(ref)
            properties.append(Property(name=f"qureddy:component.{role.value}", value=ref))
        return properties

    refs = add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select,
        algorithm_properties=algorithm_properties,
        extra_properties=composition,
    )
    if edges:
        _link_components(bom, refs, children, edges)
    return refs


def _link_components(
    bom: Bom,
    refs: dict[str, str],
    children: dict[str, AlgorithmSpec],
    edges: dict[str, list[str]],
) -> None:
    """Register shared assets once, then point each composition at the existing objects."""
    for ref, algorithm in children.items():
        add_algorithm_component(
            bom,
            name=algorithm.name,
            ref=ref,
            algorithm_properties=_properties(algorithm),
            provides_edges=None,
        )
    components = {item.bom_ref.value: item for item in bom.components}
    for name, targets in edges.items():
        bom.register_dependency(components[refs[name]], depends_on=[components[r] for r in targets])
