# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""IKE-specific selection for the shared CycloneDX crypto-asset emitter."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.output.cbom_assets import (
    POSITIVE_OBSERVATIONS,
    add_algorithm_assets,
    algorithm_ref,
    select_algorithm_by_evidence_type,
)
from qureddy.output.cbom_cipher import cipher_algorithm_properties, mac_algorithm_properties
from qureddy.output.cbom_components import key_exchange_algorithm_properties

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, ScanResult


def add_ike_transport_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Inventory each reported encryption, PRF, and integrity identifier."""
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_algorithm_by_evidence_type("ike.cipher"),
        algorithm_properties=cipher_algorithm_properties,
    )
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_algorithm_by_evidence_type("ike.prf", "ike.integrity"),
        algorithm_properties=mac_algorithm_properties,
    )
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_algorithm_by_evidence_type("ike.dh_group"),
        algorithm_properties=key_exchange_algorithm_properties,
    )


def patch_ike_transform_types(payload: dict[str, Any], result: ScanResult) -> None:
    """Project observed IKEv2 transforms into CycloneDX's native contract."""
    declared = {
        component.get("bom-ref")
        for component in payload.get("components", [])
        if isinstance(component, dict)
    }
    fields = {
        "ike.cipher": "encr",
        "ike.prf": "prf",
        "ike.integrity": "integ",
        "ike.dh_group": "ke",
    }
    for component in payload.get("components", []):
        protocol = component.get("cryptoProperties", {}).get("protocolProperties", {})
        if protocol.get("type") != "ike" or protocol.get("version") != "2.0":
            continue
        transforms: dict[str, list[dict[str, Any]]] = {field: [] for field in fields.values()}
        for evidence in result.evidence:
            item = _ike_transform_entry(evidence, fields, declared)
            if item is not None:
                field, entry = item
                if entry not in transforms[field]:
                    transforms[field].append(entry)
        native = {
            field: sorted(entries, key=_ike_transform_sort_key)
            for field, entries in transforms.items()
            if entries
        }
        if native:
            protocol["ikev2TransformTypes"] = native


def _ike_transform_entry(
    evidence: Evidence, fields: dict[str, str], declared: set[Any]
) -> tuple[str, dict[str, Any]] | None:
    field = fields.get(evidence.evidence_type)
    if (
        field is None
        or evidence.observation_type not in POSITIVE_OBSERVATIONS
        or evidence.protocol != "ike"
        or evidence.protocol_version is None
        or _ike_version(evidence.protocol_version) != "2.0"
        or evidence.algorithm is None
    ):
        return None
    ref = algorithm_ref(evidence.algorithm)
    if ref not in declared:
        return None
    entry: dict[str, Any] = {"algorithm": ref}
    if field == "ke":
        if evidence.ike_group_id is None:
            return None
        entry["group"] = evidence.ike_group_id
    else:
        entry["name"] = evidence.algorithm
    return field, entry


def _ike_transform_sort_key(entry: dict[str, Any]) -> tuple[str, int, str]:
    return (
        str(entry.get("name", "")),
        int(entry.get("group", -1)),
        str(entry["algorithm"]),
    )


def _ike_version(protocol_version: str) -> str:
    """Convert the evidence spelling (``IKEv2``) to CycloneDX's bare version."""
    if protocol_version.startswith("IKEv"):
        return f"{protocol_version.removeprefix('IKEv')}.0"
    return protocol_version
