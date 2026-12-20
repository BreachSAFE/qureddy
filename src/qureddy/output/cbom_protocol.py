# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CycloneDX protocol-asset projection for observed CBOM protocols."""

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
    from qureddy.core.vocabulary import StartTLSMode


def add_protocol_components(
    bom: Bom,
    result: ScanResult,
    algorithm_refs: dict[str, str],
    provides_edges: dict[str, list[str]],
) -> None:
    """Add one protocol asset per unique observed protocol and version."""
    positive_evidence = _positive_protocol_evidence(result)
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
                result.target.starttls_mode if protocol == "tls" else None,
            )
        )
        add_provides_edge(provides_edges, ref)


def _positive_protocol_evidence(result: ScanResult) -> list[Evidence]:
    """Return only positive observations that identify a protocol version."""
    return [
        evidence
        for evidence in result.evidence
        if evidence.observation_type in POSITIVE_OBSERVATIONS
        and evidence.protocol_version
        and (not is_tls13_suite_probe(evidence) or is_accepted_tls13_suite(evidence))
    ]


def _protocol_cipher_suites(
    evidence: list[Evidence], algorithm_refs: dict[str, str]
) -> list[ProtocolPropertiesCipherSuite]:
    """Build deterministic cipher-suite entries for one protocol version."""
    observed_names = sorted(
        {
            observed_name
            for item in evidence
            if (observed_name := _protocol_cipher_name(item)) is not None
        }
    )
    return [
        _protocol_cipher_suite(observed_name, evidence, algorithm_refs)
        for observed_name in observed_names
    ]


def _protocol_cipher_suite(
    observed_name: str,
    evidence: list[Evidence],
    algorithm_refs: dict[str, str],
) -> ProtocolPropertiesCipherSuite:
    cipher_suite, identifiers = cipher_suite_identity(observed_name)
    group_refs = sorted(
        {
            algorithm_refs[item.negotiated_group]
            for item in evidence
            if _protocol_cipher_name(item) == observed_name
            and item.negotiated_group in algorithm_refs
        }
    )
    constituent_refs = _constituent_refs(observed_name, algorithm_refs)
    return ProtocolPropertiesCipherSuite(
        name=cipher_suite,
        algorithms=[
            *(BomRef(value=ref) for ref in constituent_refs),
            *(BomRef(value=ref) for ref in group_refs),
        ],
        identifiers=identifiers,
    )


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


def _protocol_cipher_name(evidence: Evidence) -> str | None:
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
    starttls_mode: StartTLSMode | None,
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
        properties=_transport_properties(protocol, starttls_mode),
        crypto_properties=CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(
                type=protocol_type,
                version=_bare_protocol_version(protocol, protocol_version),
                cipher_suites=cipher_suites or None,
            ),
        ),
    )


def _transport_properties(protocol: str, starttls_mode: StartTLSMode | None) -> list[Property]:
    """Return the TLS transport identity properties for a protocol component."""
    if protocol != "tls":
        return []
    transport_mode = starttls_mode.value if starttls_mode is not None else "direct"
    properties = [Property(name="qureddy:transport_mode", value=transport_mode)]
    if starttls_mode is not None:
        properties.append(Property(name="qureddy:starttls_mode", value=starttls_mode.value))
    return properties


def _bare_protocol_version(protocol: str, protocol_version: str) -> str:
    """Return the CycloneDX bare protocol version."""
    if protocol == "tls" and protocol_version.startswith("TLSv"):
        rest = protocol_version.removeprefix("TLSv")
        return rest if "." in rest else f"{rest}.0"
    if protocol == "ike" and protocol_version.startswith("IKEv"):
        return f"{protocol_version.removeprefix('IKEv')}.0"
    return protocol_version
