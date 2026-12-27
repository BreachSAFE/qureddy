# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CycloneDX protocol-asset projection for observed CBOM protocols.

Positive evidence -> protocol and version -> suites with identifiers and algorithm refs.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    CryptoAssetType,
    CryptoProperties,
    ProtocolProperties,
    ProtocolPropertiesCipherSuite,
    ProtocolPropertiesType,
)

from qureddy.core.tls_cipher_suites import cipher_suite_identity
from qureddy.output.cbom_assets import (
    POSITIVE_OBSERVATIONS,
    add_provides_edge,
    algorithm_ref,
    protocol_ref,
)
from qureddy.output.cbom_cipher import decompose_cipher_suite
from qureddy.output.tls13_suites import is_accepted_tls13_suite, is_tls13_suite_probe

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import Evidence, ScanResult


def add_protocol_components(
    bom: Bom,
    result: ScanResult,
    algorithm_refs: dict[str, str],
    provides_edges: dict[str, list[str]],
) -> None:
    """Add one protocol asset per unique observed protocol and version."""
    positive_evidence = [item for item in result.evidence if is_protocol_observation(item)]
    protocol_versions = {
        (evidence.protocol, evidence.protocol_version)
        for evidence in positive_evidence
        if evidence.protocol_version is not None
    }
    for protocol, protocol_version in sorted(protocol_versions):
        matching = [
            evidence
            for evidence in positive_evidence
            if (evidence.protocol, evidence.protocol_version) == (protocol, protocol_version)
        ]
        ref = protocol_ref(protocol, protocol_version)
        bom.components.add(
            _protocol_component(
                protocol,
                protocol_version,
                ref,
                _protocol_cipher_suites(matching, algorithm_refs),
                result.target.transport_fields() if protocol == "tls" else {},
            )
        )
        add_provides_edge(provides_edges, ref)


def is_protocol_observation(evidence: Evidence) -> bool:
    """Use the same eligibility rule for a protocol component and its suite occurrences."""
    return (
        evidence.observation_type in POSITIVE_OBSERVATIONS
        and bool(evidence.protocol_version)
        and (not is_tls13_suite_probe(evidence) or is_accepted_tls13_suite(evidence))
    )


def _protocol_cipher_suites(
    evidence: list[Evidence], algorithm_refs: dict[str, str]
) -> list[ProtocolPropertiesCipherSuite]:
    """Merge runtime spellings of each suite within one protocol version."""
    suites: dict[str, ProtocolPropertiesCipherSuite] = {}
    for item in evidence:
        if (observed := protocol_cipher_name(item)) is None:
            continue
        name, identifiers = cipher_suite_identity(observed)
        if name not in suites:
            suites[name] = ProtocolPropertiesCipherSuite(name=name)
        suite = suites[name]
        suite.identifiers.update(identifiers)
        # Opaque components are keyed by their observed spelling.
        for ref in _constituent_refs(observed, algorithm_refs):
            suite.algorithms.add(BomRef(value=ref))
        # Legacy rows repeat the packed suite name in negotiated_group.
        group = item.negotiated_group
        if group and group != observed and group in algorithm_refs:
            suite.algorithms.add(BomRef(value=algorithm_refs[group]))
    return [suites[name] for name in sorted(suites)]


def _constituent_refs(observed_name: str, algorithm_refs: dict[str, str]) -> list[str]:
    parts = decompose_cipher_suite(observed_name)
    if parts is None:
        return [algorithm_refs.get(observed_name, algorithm_ref(observed_name))]
    names = [
        part
        for part in (
            parts.key_exchange,
            parts.authentication,
            parts.cipher,
            parts.digest,
        )
        if part is not None
    ]
    return list(dict.fromkeys(algorithm_refs.get(part, algorithm_ref(part)) for part in names))


def protocol_cipher_name(evidence: Evidence) -> str | None:
    """Return the suite name for native TLS protocol inventory, including legacy evidence."""
    if evidence.cipher_suite:
        return evidence.cipher_suite
    if evidence.evidence_type == "tls.legacy.cipher":
        return evidence.negotiated_group
    return None


def _protocol_component(
    protocol: str,
    protocol_version: str,
    ref: str,
    cipher_suites: list[ProtocolPropertiesCipherSuite],
    transport: dict[str, str],
) -> Component:
    """Build one CycloneDX protocol cryptographic asset."""
    protocol_type = {
        "tls": ProtocolPropertiesType.TLS,
        "ssh": ProtocolPropertiesType.SSH,
        "ike": ProtocolPropertiesType.IKE,
    }.get(protocol)
    return Component(
        name=protocol_version,
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        bom_ref=ref,
        properties=[Property(name=f"qureddy:{k}", value=v) for k, v in transport.items()],
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=protocol_type,
                version=_bare_protocol_version(protocol, protocol_version),
                cipher_suites=cipher_suites or None,
            ),
        ),
    )


def _bare_protocol_version(protocol: str, protocol_version: str) -> str:
    """Return the CycloneDX bare protocol version."""
    if protocol == "tls" and protocol_version.startswith("TLSv"):
        rest = protocol_version.removeprefix("TLSv")
        return rest if "." in rest else f"{rest}.0"
    if protocol == "ike" and protocol_version.startswith("IKEv"):
        return f"{protocol_version.removeprefix('IKEv')}.0"
    return protocol_version
