# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Render scan observations as a CycloneDX 1.7 CBOM.

The official CycloneDX model is the output contract. QuReddy and its local
OpenSSL runtime are collection-tool provenance under ``metadata.tools``;
neither is attributed to the remote endpoint. The endpoint is the stable
``metadata.component`` root and provides the cryptographic assets QuReddy
positively observed.

The ``qureddy:``-namespaced ``metadata.properties`` emitters live in
``cbom_metadata`` and the CycloneDX crypto-asset component builders live in
``cbom_components``; this module keeps ``render_cbom`` orchestration plus the
library-gap write patches (#171).

ANTIPATTERN ACCEPTED: raw-json-post-processing, because
`cyclonedx-python-lib`'s `Bom.register_dependency` has no `provides`
parameter (confirmed via `inspect.signature(Dependency.__init__)` — only
`ref`/`dependencies` exist) despite `provides` being valid CycloneDX 1.7,
and its `CertificateProperties`/`ProtocolPropertiesCipherSuite` models do
not yet expose 1.7's native ``serialNumber``/``tlsGroups`` fields. The
final-byte patch is limited to these upstream API gaps; everything
else is delegated to ``JsonV1Dot7``.
"""

from __future__ import annotations

import json
import sys
import warnings
from typing import IO, TYPE_CHECKING, Any, cast

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.tool import ToolRepository
from cyclonedx.output.json import JsonV1Dot7

from qureddy.core.errors import CbomError
from qureddy.core.models import ObservationType, OpenSSLDependency, ScanResult
from qureddy.core.registry_identifiers import format_registry_identifiers
from qureddy.output.cbom_assets import ENDPOINT_REF
from qureddy.output.cbom_certificate import patch_certificate_fields
from qureddy.output.cbom_components import (
    add_algorithm_components,
    add_certificate_component,
    add_cipher_suite_components,
    certificate_component_ref,
)
from qureddy.output.cbom_email import add_domain_components
from qureddy.output.cbom_ike import add_ike_transport_components, patch_ike_transform_types
from qureddy.output.cbom_legacy import add_legacy_cipher_components
from qureddy.output.cbom_metadata import (
    add_scan_status_properties,
    add_scan_target_metadata,
    openssl_tool_properties,
    tool_dependency_properties,
)
from qureddy.output.cbom_native import (
    assert_library_serialization_shape,
    attach_native_findings,
    patch_native_crypto_fields,
    patch_protocol_related_assets,
    patch_provides_edges,
    patch_tls_group_fields,
)
from qureddy.output.cbom_protocol import add_protocol_components
from qureddy.output.cbom_semantics import validate_cbom_semantics
from qureddy.output.cbom_ssh import (
    add_ssh_host_key_components,
    add_ssh_kex_components,
    add_ssh_server_identity_properties,
    add_ssh_transport_components,
)
from qureddy.output.cbom_tls_handshake import add_tls_handshake_components
from qureddy.output.cbom_wallet import add_wallet_signature_components, wallet_identity_properties

# Compatibility aliases for the existing CBOM seam tests/importers. The implementation
# lives in cbom_native so the orchestration module stays under the repository size ceiling.
_assert_library_serialization_shape = assert_library_serialization_shape
_patch_native_crypto_fields = patch_native_crypto_fields
_patch_tls_group_fields = patch_tls_group_fields
_patch_protocol_related_assets = patch_protocol_related_assets

if TYPE_CHECKING:
    from qureddy.core.certificate import CertificateObservation

_QUREDDY_TOOL_REF = "tool/qureddy"


def render_cbom(
    result: ScanResult,
    stream: IO[str] | None = None,
    *,
    reproducible: bool = False,
    compact: bool = False,
) -> None:
    """Render typed scan observations as CycloneDX 1.7.

    Issue #239: `stream: IO[str] = sys.stdout` as a default is resolved
    once at function-definition time, not per call — same root cause as
    #237/#238. Resolve at call time instead.

    When ``reproducible`` is set, the per-run identity fields (the CycloneDX
    serialNumber and metadata.timestamp, plus the scan id and start/finish
    times) are omitted so the same scan is byte- and digest-reproducible for
    content addressing (#162). The observed crypto content is unchanged.

    When ``compact`` is set the final document is minified to a single line
    (issue #133); the default stays indent=2. Either way exactly one parseable
    CycloneDX document plus a trailing newline is written (issue #30).
    """
    target_stream = stream if stream is not None else sys.stdout
    payload = build_cbom_payload(result, reproducible=reproducible)
    render_cbom_payload(payload, target_stream, compact=compact)


def render_cbom_payload(
    payload: dict[str, Any],
    stream: IO[str] | None = None,
    *,
    compact: bool = False,
) -> None:
    """Serialize one validated CBOM payload to the requested output stream."""
    target_stream = stream if stream is not None else sys.stdout
    _write_payload(target_stream, payload, compact=compact)


def build_cbom_payload(
    result: ScanResult,
    *,
    reproducible: bool = False,
) -> dict[str, Any]:
    """Build the final CycloneDX payload once for multiple output projections."""
    bom = Bom()
    if reproducible:
        # The Bom() constructor auto-generates a random serialNumber and an
        # emission timestamp; drop both (they are optional in CycloneDX) so the
        # output is content-addressable.
        # The library stub types these non-optional, but both are optional in
        # CycloneDX and are omitted from output when None (verified at runtime).
        bom.serial_number = None  # type: ignore[assignment]
        bom.metadata.timestamp = None  # type: ignore[assignment]
    provides_edges: dict[str, list[str]] = {}

    # WHY: adding this same object to bom.components makes the library's
    # BomRefDiscriminator visit it twice and replace "endpoint" with a random
    # ref. metadata.component already establishes the document root.
    endpoint = _build_endpoint_component(result)
    bom.metadata.component = endpoint
    _add_tool_provenance(bom, result, reproducible=reproducible)
    add_scan_status_properties(bom, result, reproducible=reproducible)
    add_scan_target_metadata(bom, result, reproducible=reproducible)
    certificates = _add_observed_components(bom, result, provides_edges)
    bom.register_dependency(endpoint)
    return _build_payload_with_library_gap_patches(
        bom,
        provides_edges,
        tuple(
            (reference, certificate.serial, certificate_pem)
            for reference, certificate, certificate_pem in certificates
        ),
        result=result,
        reproducible=reproducible,
    )


def _add_observed_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> tuple[tuple[str, CertificateObservation, str | None], ...]:
    """Add every observed crypto asset and return the captured certificate."""
    algorithm_refs = add_algorithm_components(bom, result, provides_edges)
    add_domain_components(bom, result, provides_edges)
    add_ssh_host_key_components(bom, result, provides_edges)
    add_wallet_signature_components(bom, result, provides_edges)
    add_ssh_kex_components(bom, result, provides_edges)
    add_ssh_transport_components(bom, result, provides_edges)
    add_ike_transport_components(bom, result, provides_edges)
    algorithm_refs.update(add_cipher_suite_components(bom, result, provides_edges))
    algorithm_refs.update(add_legacy_cipher_components(bom, result, provides_edges))
    add_protocol_components(bom, result, algorithm_refs, provides_edges)
    add_tls_handshake_components(bom, result, algorithm_refs, provides_edges)
    certificates = _certificate_records(result)
    for certificate, _certificate_pem in certificates:
        reference = certificate_component_ref(certificate)
        add_certificate_component(bom, certificate, provides_edges, certificate_ref=reference)
    return tuple(
        (certificate_component_ref(certificate), certificate, certificate_pem)
        for certificate, certificate_pem in certificates
    )


def _observed_certificates(result: ScanResult) -> list[CertificateObservation]:
    """Certificates captured by OBSERVED evidence, in evidence order."""
    return [
        evidence.certificate_record
        for evidence in result.evidence
        if evidence.observation_type is ObservationType.OBSERVED
        and evidence.certificate_record is not None
    ]


def _captured_certificate(result: ScanResult) -> CertificateObservation | None:
    """Return the certificate already captured by the scan, never refetch it."""
    observations = _observed_certificates(result)
    if len(observations) > 1:
        msg = f"expected at most one captured leaf certificate, got {len(observations)}"
        raise CbomError(msg)
    return observations[0] if observations else None


def _certificate_records(
    result: ScanResult,
) -> list[tuple[CertificateObservation, str | None]]:
    """Return every observed certificate and its paired captured PEM."""
    return [
        (evidence.certificate_record, evidence.certificate_pem)
        for evidence in result.evidence
        if evidence.observation_type is ObservationType.OBSERVED
        and evidence.certificate_record is not None
    ]


def _captured_certificate_pem(result: ScanResult) -> str | None:
    """Return the in-memory PEM paired with the captured leaf certificate."""
    return next(
        (
            evidence.certificate_pem
            for evidence in result.evidence
            if evidence.certificate_record is not None and evidence.certificate_pem is not None
        ),
        None,
    )


def _build_endpoint_component(result: ScanResult) -> Component:
    target = result.target
    endpoint_name = target.host if target.port is None else f"{target.host}:{target.port}"
    if target.scheme in {"btc", "eth", "ltc"} and target.subject:
        endpoint_name = target.subject
    endpoint = Component(
        name=endpoint_name,
        type=ComponentType.APPLICATION,
        bom_ref=ENDPOINT_REF,
    )
    asset = next(iter(result.assets), None)
    if asset is not None and asset.protocol_identifiers:
        endpoint.properties.add(
            Property(
                name="qureddy:protocol_identifiers",
                value=format_registry_identifiers(asset.protocol_identifiers),
            )
        )
    add_ssh_server_identity_properties(endpoint, result)
    for property_ in wallet_identity_properties(result):
        endpoint.properties.add(property_)
    offered = _legacy_protocol_versions(result, ObservationType.OFFERED)
    not_offered = sorted(_legacy_protocol_versions(result, ObservationType.NOT_OFFERED) - offered)
    if not_offered:
        # A CBOM inventories what the endpoint provides.  Keep completed
        # negative legacy checks as endpoint evidence, never as protocol
        # components or ``provides`` edges (#642).
        endpoint.properties.add(
            Property(name="qureddy:protocol.not_offered", value=",".join(not_offered))
        )
    return endpoint


def _legacy_protocol_versions(result: ScanResult, observation_type: ObservationType) -> set[str]:
    return {
        evidence.protocol_version
        for evidence in result.evidence
        if evidence.evidence_type == "tls.legacy.protocol"
        and evidence.observation_type is observation_type
        and evidence.protocol_version is not None
    }


def _add_tool_provenance(bom: Bom, result: ScanResult, *, reproducible: bool = False) -> None:
    """Record QuReddy and local OpenSSL as collection tools."""
    tools = [
        Component(
            name="qureddy",
            type=ComponentType.APPLICATION,
            bom_ref=_QUREDDY_TOOL_REF,
            version=result.scan.scanner_version,
        )
    ]
    for dependency in result.dependencies:
        if dependency.failure_category is not None:
            continue
        if isinstance(dependency, OpenSSLDependency):
            properties = openssl_tool_properties(dependency, reproducible=reproducible)
        else:
            properties = tool_dependency_properties(dependency, reproducible=reproducible)
        tools.append(
            Component(
                name=dependency.name,
                type=ComponentType.APPLICATION,
                bom_ref=f"tool/{dependency.name}",
                version=dependency.version,
                properties=properties,
            )
        )
    bom.metadata.tools = ToolRepository(components=tools)


def _build_payload_with_library_gap_patches(
    bom: Bom,
    provides_edges: dict[str, list[str]],
    certificates: tuple[tuple[str, str, str | None], ...],
    *,
    result: ScanResult,
    reproducible: bool = False,
) -> dict[str, Any]:
    """Build the final payload, then fill the 1.7 fields the library omits.

    The library serialization is only an intermediate parsed back into a dict.
    The public renderer controls the final byte layout after these semantic
    patches have completed.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message=".*no defined dependencies.*")
        serialized = JsonV1Dot7(bom).output_as_string(indent=2)
    payload = json.loads(serialized)
    if not isinstance(payload, dict):
        raise TypeError("CycloneDX serializer returned a non-object payload")
    assert_library_serialization_shape(payload, bool(certificates))
    patch_provides_edges(payload, provides_edges)
    patch_certificate_fields(payload, certificates)
    patch_native_crypto_fields(payload)
    patch_tls_group_fields(payload, result)
    patch_ike_transform_types(payload, result)
    patch_protocol_related_assets(payload, result)
    attach_native_findings(payload, result, reproducible=reproducible)
    validate_cbom_semantics(payload)
    return cast("dict[str, Any]", payload)


def _write_payload(stream: IO[str], payload: dict[str, Any], *, compact: bool) -> None:
    """Emit the final CBOM bytes plus a trailing newline.

    Keep final machine bytes representable on locale-dependent Windows streams. JSON
    consumers recover the original Unicode from escapes.
    """
    if compact:
        stream.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=True))
    else:
        stream.write(json.dumps(payload, indent=2, ensure_ascii=True))
    stream.write("\n")
