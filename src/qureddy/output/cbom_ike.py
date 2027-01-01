# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""IKE-specific selection for the shared CycloneDX crypto-asset emitter."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from qureddy.output.cbom_assets import (
    POSITIVE_OBSERVATIONS,
    add_algorithm_assets,
    algorithm_ref,
    select_algorithm_by_evidence_type,
)
from qureddy.output.cbom_cipher import cipher_algorithm_properties, mac_algorithm_properties
from qureddy.output.cbom_components import key_exchange_algorithm_properties
from qureddy.output.cbom_protocol import _ike_version

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, ScanResult

_SUPPORTED_IKE_VERSIONS = frozenset({"1.0", "2.0"})
_IKE_FIELDS = {
    "ike.cipher": "encr",
    "ike.prf": "prf",
    "ike.integrity": "integ",
    "ike.dh_group": "ke",
}


def ikev2_transform_field(evidence: Evidence) -> str | None:
    """Share the version and observation gate between inventory and guidance."""
    if (
        evidence.observation_type not in POSITIVE_OBSERVATIONS
        or evidence.protocol != "ike"
        or evidence.protocol_version is None
        or _ike_version(evidence.protocol_version) != "2.0"
        or not evidence.algorithm
    ):
        return None
    if evidence.evidence_type == "ike.addke.selected":
        return "addke"
    return _IKE_FIELDS.get(evidence.evidence_type)


def add_ike_transport_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Inventory each reported encryption, PRF, and integrity identifier."""
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=_select_ike_algorithm("ike.cipher"),
        algorithm_properties=cipher_algorithm_properties,
    )
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=_select_ike_algorithm("ike.prf", "ike.integrity"),
        algorithm_properties=mac_algorithm_properties,
    )
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=_select_ike_algorithm("ike.dh_group", "ike.addke.selected"),
        algorithm_properties=key_exchange_algorithm_properties,
    )


def _select_ike_algorithm(*evidence_types: str) -> Callable[[Evidence], str | None]:
    """Select only versioned IKE transform evidence for algorithm assets."""
    select = select_algorithm_by_evidence_type(*evidence_types)

    def select_versioned_ike(evidence: Evidence) -> str | None:
        if (
            evidence.protocol != "ike"
            or evidence.protocol_version is None
            or _ike_version(evidence.protocol_version) not in _SUPPORTED_IKE_VERSIONS
        ):
            return None
        return select(evidence)

    return select_versioned_ike


def patch_ike_transform_types(payload: dict[str, Any], result: ScanResult) -> None:
    """Project observed IKEv2 transforms into CycloneDX's native contract."""
    declared = {
        component.get("bom-ref")
        for component in payload.get("components", [])
        if isinstance(component, dict)
    }
    for component in payload.get("components", []):
        protocol = _ike_v2_protocol_properties(component)
        if protocol is None:
            continue
        native = _native_ike_transform_types(result, declared)
        if native:
            protocol["ikev2TransformTypes"] = native


def _ike_v2_protocol_properties(component: Any) -> dict[str, Any] | None:
    if not isinstance(component, dict):
        return None
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        return None
    protocol = crypto.get("protocolProperties")
    if not isinstance(protocol, dict):
        return None
    if protocol.get("type") != "ike" or protocol.get("version") != "2.0":
        return None
    return protocol


def _native_ike_transform_types(
    result: ScanResult, declared: set[Any]
) -> dict[str, list[dict[str, Any]]]:
    transforms: dict[str, list[dict[str, Any]]] = {field: [] for field in _IKE_FIELDS.values()}
    for evidence in result.evidence:
        item = _ike_transform_entry(evidence, declared)
        if item is not None:
            _append_unique_transform(transforms, *item)
    return {
        field: sorted(entries, key=_ike_transform_sort_key)
        for field, entries in transforms.items()
        if entries
    }


def _append_unique_transform(
    transforms: dict[str, list[dict[str, Any]]], field: str, entry: dict[str, Any]
) -> None:
    if entry not in transforms[field]:
        transforms[field].append(entry)


def _ike_transform_entry(
    evidence: Evidence, declared: set[Any]
) -> tuple[str, dict[str, Any]] | None:
    field = ikev2_transform_field(evidence)
    if field is None or field == "addke" or evidence.algorithm is None:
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
