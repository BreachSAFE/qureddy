# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS and mail evidence → distinct cryptographic material with every publishing record."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.crypto import RelatedCryptoMaterialProperties, RelatedCryptoMaterialType

from qureddy.core.dns_assets import DNSMaterial, dns_materials, signing_method
from qureddy.output.cbom_assets import add_algorithm_component, algorithm_ref
from qureddy.output.cbom_cipher import hash_algorithm_properties
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.cbom_material import add_material

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from cyclonedx.model.bom import Bom

    from qureddy.core.dns import DNSObservation
    from qureddy.core.models import ScanResult


def _ref(asset: DNSMaterial) -> str:
    """Preserve association semantics and the entire fingerprint in the BOM identity."""
    role = asset.role.lower().replace(" ", "-")
    method = (asset.algorithm or "unknown").lower()
    return f"crypto/dns/{role}/{method}/{asset.identifier}"


def dns_refs(row: DNSObservation) -> Iterator[str]:
    """Use the same identity for native occurrences and the components they reference."""
    for signature in row.details:
        yield algorithm_ref(signing_method(signature.algorithm))
    for asset in dns_materials(row):
        yield _ref(asset)
        if asset.algorithm:
            yield algorithm_ref(asset.algorithm)


def _material(asset: DNSMaterial) -> RelatedCryptoMaterialProperties:
    link = BomRef(value=algorithm_ref(asset.algorithm)) if asset.algorithm else None
    if asset.kind == "digest":
        return RelatedCryptoMaterialProperties(
            type=RelatedCryptoMaterialType.DIGEST,
            value=asset.identifier,
            format="hex",
            size=len(asset.identifier) * 4,
            algorithm_ref=link,
        )
    return RelatedCryptoMaterialProperties(
        type=RelatedCryptoMaterialType(asset.kind),
        id=f"sha256:{asset.identifier}",
        algorithm_ref=link,
    )


def add_dns_components(
    bom: Bom, result: ScanResult, refs: Mapping[str, str], provides_edges: dict[str, list[str]]
) -> None:
    """Material identity is independent of the number of routes that published it."""
    sources: dict[DNSMaterial, set[str]] = defaultdict(set)
    methods: set[tuple[str, bool]] = set()
    for item in result.evidence:
        if item.dns and item.dns.usable_response:
            methods.update((signing_method(sig.algorithm), False) for sig in item.dns.details)
            for asset in dns_materials(item.dns):
                sources[asset].add(refs[item.id])

    methods.update(
        (asset.algorithm, asset.kind == "digest") for asset in sources if asset.algorithm
    )
    for name, digest in sorted(methods):
        properties = (
            hash_algorithm_properties(name) if digest else signature_algorithm_properties(name)
        )
        add_algorithm_component(
            bom,
            name=name,
            ref=algorithm_ref(name),
            provides_edges=provides_edges,
            algorithm_properties=properties,
        )
    for asset, ids in sources.items():
        add_material(
            bom,
            name=f"{asset.role} · {asset.identifier[:12]}",
            ref=_ref(asset),
            material=_material(asset),
            provides_edges=provides_edges,
            properties=[Property(name="qureddy:dns.evidence", value=ref) for ref in sorted(ids)],
        )
