# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS and mail evidence → distinct cryptographic material with every publishing record."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.crypto import RelatedCryptoMaterialProperties, RelatedCryptoMaterialType

from qureddy.core.crypto_catalog import ComponentRole, Protocol
from qureddy.core.crypto_catalog.builtin import builtin_catalog
from qureddy.core.dns_assets import DNSMaterial, dns_materials, signing_method
from qureddy.output.cbom_assets import add_algorithm_component, algorithm_ref
from qureddy.output.cbom_cipher import hash_algorithm_properties
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.cbom_material import add_material

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping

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
    for number in dict.fromkeys(sig.algorithm for sig in row.details):
        yield algorithm_ref(signing_method(number))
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


def add_domain_signature(
    bom: Bom,
    provides_edges: dict[str, list[str]],
    method: int | str,
    level: int | None = None,
) -> None:
    """DNSSEC wire number or DKIM/ARC declaration → one signature and its catalog roles.

    DNSSEC 5 and 7 share a report spelling. Resolve the observed number before
    deduplicating components so neither requires a reverse lookup by display name.
    """
    catalog = builtin_catalog()
    if isinstance(method, int):
        name = signing_method(method)
        parts = catalog.resolve_components(Protocol.DNSSEC, "iana-dnssec.algorithm", str(method))
    else:
        name = method
        parts = catalog.resolve_components(Protocol.DKIM, "dkim.signature", name)
    properties = signature_algorithm_properties(name, level)
    roles = []
    for role, algorithm in parts:
        roles.append(Property(name=f"qureddy:signature.{role.value}", value=algorithm.name))
        if role is ComponentRole.AUTHENTICATION and properties is not None:
            properties.curve = algorithm.facts.curve
            if properties.classical_security_level is None:
                properties.classical_security_level = algorithm.facts.classical_security_level
    add_algorithm_component(
        bom,
        name=name,
        ref=algorithm_ref(name),
        provides_edges=provides_edges,
        algorithm_properties=properties,
        properties=roles,
    )


def _dns_inventory(
    result: ScanResult, refs: Mapping[str, str]
) -> tuple[set[int], dict[DNSMaterial, set[str]]]:
    """Collect signing algorithms and source references from usable replies only."""
    sources: dict[DNSMaterial, set[str]] = defaultdict(set)
    signatures: set[int] = set()
    for item in result.evidence:
        if item.dns and item.dns.usable_response:
            signatures.update(key.algorithm for key in item.dns.keys)
            signatures.update(sig.algorithm for sig in item.dns.details)
            for asset in dns_materials(item.dns):
                sources[asset].add(refs[item.id])
    return signatures, sources


def add_dns_components(
    bom: Bom, result: ScanResult, refs: Mapping[str, str], provides_edges: dict[str, list[str]]
) -> None:
    """Material identity is independent of the number of routes that published it."""
    signatures, sources = _dns_inventory(result, refs)
    for number in sorted(signatures):
        add_domain_signature(bom, provides_edges, number)
    _add_digests(bom, provides_edges, sources)
    for asset, ids in sources.items():
        add_material(
            bom,
            name=f"{asset.role} · {asset.identifier[:12]}",
            ref=_ref(asset),
            material=_material(asset),
            provides_edges=provides_edges,
            properties=[Property(name="qureddy:dns.evidence", value=ref) for ref in sorted(ids)],
        )


def _add_digests(
    bom: Bom, provides_edges: dict[str, list[str]], sources: Iterable[DNSMaterial]
) -> None:
    """A DS digest and a TLSA matching type can identify the same catalog hash."""
    digests = {a.algorithm for a in sources if a.kind == "digest" and a.algorithm}
    for name in sorted(digests):
        add_algorithm_component(
            bom,
            name=name,
            ref=algorithm_ref(name),
            provides_edges=provides_edges,
            algorithm_properties=hash_algorithm_properties(name),
        )
