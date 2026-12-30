# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Emit public cryptographic material and complete the library's missing 1.7 fields."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import CryptoAssetType, CryptoProperties

from qureddy.output.cbom_assets import add_provides_edge

if TYPE_CHECKING:
    from collections.abc import Iterable

    from cyclonedx.model import Property
    from cyclonedx.model.bom import Bom
    from cyclonedx.model.crypto import RelatedCryptoMaterialProperties


def add_material(
    bom: Bom,
    *,
    ref: str,
    name: str,
    material: RelatedCryptoMaterialProperties,
    provides_edges: dict[str, list[str]],
    properties: Iterable[Property] = (),
) -> None:
    """One identity per asset. Callers group the evidence before insertion."""
    bom.components.add(
        Component(
            name=name,
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=ref,
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                related_crypto_material_properties=material,
            ),
            properties=properties,
        )
    )
    add_provides_edge(provides_edges, ref)


def patch_material_fields(material: dict[str, Any]) -> None:
    """Project explicit fingerprints and digest references into native 1.7 fields."""
    identity = material.get("id", "")
    if identity.startswith("sha256:"):
        material["fingerprint"] = {"alg": "SHA-256", "content": identity.removeprefix("sha256:")}
    if ("fingerprint" in material or material.get("type") == "digest") and (
        algorithm := material.pop("algorithmRef", None)
    ):
        material["relatedCryptographicAssets"] = [{"type": "algorithm", "ref": algorithm}]
