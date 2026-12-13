# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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

from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.tool import ToolRepository
from cyclonedx.output.json import JsonV1Dot7

from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.errors import CbomError
from qureddy.core.models import ObservationType, OpenSSLDependency, ScanResult
from qureddy.core.tls_cipher_suites import cipher_suite_identity
from qureddy.output.cbom_assets import ENDPOINT_REF, POSITIVE_OBSERVATIONS, algorithm_ref
from qureddy.output.cbom_components import (
    CERTIFICATE_REF,
    add_algorithm_components,
    add_certificate_component,
    add_cipher_suite_components,
    add_protocol_components,
)
from qureddy.output.cbom_ike import add_ike_transport_components
from qureddy.output.cbom_legacy import add_legacy_cipher_components
from qureddy.output.cbom_metadata import (
    add_scan_status_properties,
    add_scan_target_metadata,
    evidence_occurrences,
    finding_annotations,
    openssl_tool_properties,
    tool_dependency_properties,
)
from qureddy.output.cbom_semantics import validate_cbom_semantics
from qureddy.output.cbom_ssh import (
    add_ssh_host_key_components,
    add_ssh_kex_components,
    add_ssh_server_identity_properties,
    add_ssh_transport_components,
)
from qureddy.output.cbom_tls_handshake import add_tls_handshake_components
from qureddy.output.cbom_wallet import add_wallet_signature_components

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
    add_scan_status_properties(bom, result)
    add_scan_target_metadata(bom, result, reproducible=reproducible)
    certificate = _add_observed_components(bom, result, provides_edges)
    bom.register_dependency(endpoint)
    return _build_payload_with_library_gap_patches(
        bom,
        provides_edges,
        certificate.serial if certificate is not None else None,
        result=result,
        reproducible=reproducible,
    )


def _add_observed_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> CertificateObservation | None:
    """Add every observed crypto asset and return the captured certificate."""
    algorithm_refs = add_algorithm_components(bom, result, provides_edges)
    add_ssh_host_key_components(bom, result, provides_edges)
    add_wallet_signature_components(bom, result, provides_edges)
    add_ssh_kex_components(bom, result, provides_edges)
    add_ssh_transport_components(bom, result, provides_edges)
    add_ike_transport_components(bom, result, provides_edges)
    add_cipher_suite_components(bom, result, provides_edges)
    add_legacy_cipher_components(bom, result, provides_edges)
    add_protocol_components(bom, result, algorithm_refs, provides_edges)
    add_tls_handshake_components(bom, result, algorithm_refs, provides_edges)
    certificate = _captured_certificate(result)
    if certificate is not None:
        add_certificate_component(bom, certificate, provides_edges)
    return certificate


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


def _build_endpoint_component(result: ScanResult) -> Component:
    endpoint = Component(
        name=f"{result.target.host}:{result.target.port}",
        type=ComponentType.APPLICATION,
        bom_ref=ENDPOINT_REF,
    )
    add_ssh_server_identity_properties(endpoint, result)
    return endpoint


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


def _apply_native_to_component(
    component: dict[str, Any],
    occurrences: dict[str, list[dict[str, str]]],
    verdicts: dict[str, list[dict[str, str]]],
) -> None:
    """Attach evidence occurrences and verdict properties to a single component dict."""
    ref = component.get("bom-ref")
    if ref in occurrences:
        component["evidence"] = {"occurrences": occurrences[ref]}
    if ref in verdicts:
        properties = component.setdefault("properties", [])
        existing = {(item.get("name"), item.get("value")) for item in properties}
        for verdict in verdicts[ref]:
            pair = (verdict["name"], verdict["value"])
            if pair not in existing:
                properties.append(verdict)
                existing.add(pair)


def _reanchor_annotations(payload: dict[str, Any], annotations: list[dict[str, Any]]) -> None:
    """Re-anchor annotation subjects to the endpoint when their asset has no component.

    A finding's subject asset only exists as a component when the scan also produced its
    evidence; if it doesn't (e.g. a finding with no matching inventory), re-anchor the
    annotation to the endpoint so no subject dangles.
    """
    real_refs = {ENDPOINT_REF} | {c.get("bom-ref") for c in payload.get("components", [])}
    for annotation in annotations:
        annotation["subjects"] = [
            ref if ref in real_refs else ENDPOINT_REF for ref in annotation["subjects"]
        ]
    payload["annotations"] = annotations


def _attach_native_findings(
    payload: dict[str, Any], result: ScanResult, *, reproducible: bool
) -> None:
    """Attach evidence occurrences + verdict properties to components and add annotations.

    The library model does not expose 1.7's ``component.evidence.occurrences`` or top-level
    ``annotations``, so — like the ``provides``/``serialNumber`` gaps — they are patched into
    the serialized dict (#287). Evidence lives on the asset it describes; findings become
    subject-linked annotations; the machine verdict rides as queryable component properties.
    """
    occurrences = evidence_occurrences(result, reproducible=reproducible)
    annotations, verdicts = finding_annotations(result, reproducible=reproducible)

    endpoint = payload.get("metadata", {}).get("component")
    if endpoint:
        _apply_native_to_component(endpoint, occurrences, verdicts)
    for component in payload.get("components", []):
        _apply_native_to_component(component, occurrences, verdicts)
    if annotations:
        _reanchor_annotations(payload, annotations)


def _build_payload_with_library_gap_patches(
    bom: Bom,
    provides_edges: dict[str, list[str]],
    certificate_serial: str | None,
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
    _assert_library_serialization_shape(payload, certificate_serial is not None)
    _patch_provides_edges(payload, provides_edges)
    if certificate_serial:
        _patch_certificate_serial(payload, certificate_serial)
    _patch_native_crypto_fields(payload)
    _patch_tls_group_fields(payload, result)
    _patch_protocol_related_assets(payload)
    _attach_native_findings(payload, result, reproducible=reproducible)
    validate_cbom_semantics(payload)
    return cast("dict[str, Any]", payload)


def _assert_library_serialization_shape(payload: dict[str, Any], has_certificate: bool) -> None:
    """Fail closed if the library's intermediate JSON shape changes (#306).

    The three CycloneDX 1.7 fields patched below are intentionally outside the
    installed library model. This guard turns a library upgrade from silent
    data loss into an actionable test/runtime failure.
    """
    dependencies = payload.get("dependencies", [])
    components = payload.get("components", [])
    _assert_library_collections(dependencies, components)
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("component"), dict):
        raise CbomError("cyclonedx-python-lib JSON shape changed: metadata.component")
    if has_certificate:
        _assert_certificate_shape(components)


def _assert_library_collections(dependencies: Any, components: Any) -> None:
    """Validate the collection and reference shapes consumed by gap patches."""
    if not isinstance(dependencies, list) or not isinstance(components, list):
        raise CbomError("cyclonedx-python-lib JSON shape changed: dependencies/components")
    if any(
        not isinstance(item, dict) or not isinstance(item.get("ref"), str) for item in dependencies
    ):
        raise CbomError("cyclonedx-python-lib JSON shape changed: dependency.ref")
    if any(
        not isinstance(item, dict) or not isinstance(item.get("bom-ref"), str)
        for item in components
    ):
        raise CbomError("cyclonedx-python-lib JSON shape changed: component.bom-ref")


def _assert_certificate_shape(components: list[Any]) -> None:
    """Validate the nested certificate path used for serialNumber patching."""
    certificate = next(
        (item for item in components if item.get("bom-ref") == CERTIFICATE_REF), None
    )
    if not isinstance(certificate, dict):
        raise CbomError("cyclonedx-python-lib JSON shape changed: certificate component")
    crypto_properties = certificate.get("cryptoProperties")
    certificate_properties = (
        crypto_properties.get("certificateProperties")
        if isinstance(crypto_properties, dict)
        else None
    )
    if not isinstance(certificate_properties, dict):
        raise CbomError("cyclonedx-python-lib JSON shape changed: certificateProperties")


def _patch_provides_edges(payload: dict[str, Any], provides_edges: dict[str, list[str]]) -> None:
    """Fill in each dependency's 1.7 ``provides`` edge (library has no such parameter)."""
    for dependency in payload.get("dependencies", []):
        ref = dependency.get("ref")
        if ref in provides_edges:
            dependency["provides"] = sorted(set(provides_edges[ref]))


def _patch_certificate_serial(payload: dict[str, Any], certificate_serial: str) -> None:
    """Fill in the certificate component's 1.7 native ``serialNumber`` field."""
    certificate_component = next(
        component
        for component in payload["components"]
        if component.get("bom-ref") == CERTIFICATE_REF
    )
    certificate_component["cryptoProperties"]["certificateProperties"]["serialNumber"] = (
        certificate_serial
    )


_NATIVE_CURVE_IDS = {
    "curve25519": "other/Curve25519",
    "curve448": "other/Curve448",
    "P-256": "nist/P-256",
    "P-384": "nist/P-384",
    "P-521": "nist/P-521",
    "secp256k1": "secg/secp256k1",
}

_NATIVE_ALGORITHM_FAMILIES = {
    "AES": "AES",
    "3DES": "3DES",
    "DES": "DES",
    "CHACHA20": "ChaCha20",
    "HMAC": "HMAC",
    "ECDSA": "ECDSA",
    "ED25519": "EdDSA",
    "ED448": "EdDSA",
    "ECDH": "ECDH",
    "FFDH": "FFDH",
    "ML-KEM": "ML-KEM",
    "ML-DSA": "ML-DSA",
    "SLH-DSA": "SLH-DSA",
    "SHA-1": "SHA-1",
    "SHA-256": "SHA-2",
    "SHA-384": "SHA-2",
    "SHA-512": "SHA-2",
    "SHA3-256": "SHA-3",
    "SHA3-384": "SHA-3",
    "SHA3-512": "SHA-3",
    "RIPEMD-160": "RIPEMD",
}


def _family_from_patterns(name: str, patterns: tuple[tuple[str, str], ...]) -> str | None:
    """Return the first schema family whose verified marker occurs in a name."""
    return next((family for marker, family in patterns if marker in name), None)


def _native_family_by_primitive(
    name: str, primitive: str | None, parameter_set: str
) -> str | None:
    """Classify a known primitive using observed identifiers and registry names."""
    family: str | None = None
    if primitive == "kem" and parameter_set.startswith("ML-KEM-"):
        family = "ML-KEM"
    elif primitive == "key-agree":
        family = _family_from_patterns(
            name,
            (
                ("ECDH-", "ECDH"),
                ("CURVE25519", "ECDH"),
                ("CURVE448", "ECDH"),
                ("X25519", "ECDH"),
                ("X448", "ECDH"),
                ("DIFFIE-HELLMAN-", "FFDH"),
            ),
        )
    elif primitive in {"ae", "block-cipher", "stream-cipher"}:
        family = _family_from_patterns(
            name, (("AES", "AES"), ("3DES", "3DES"), ("DES-CBC3", "3DES"), ("CHACHA20", "ChaCha20"))
        )
    elif primitive == "mac":
        family = "HMAC" if name.startswith("HMAC-") else None
    elif primitive == "signature":
        family = _family_from_patterns(
            name,
            (
                ("ECDSA-", "ECDSA"),
                ("ECDSA_", "ECDSA"),
                ("ED25519", "EdDSA"),
                ("ED448", "EdDSA"),
                ("ML-DSA-", "ML-DSA"),
                ("SLH-DSA-", "SLH-DSA"),
                ("RSA-PSS", "RSASSA-PSS"),
                ("RSA_PSS", "RSASSA-PSS"),
                ("RSA-SHA", "RSASSA-PKCS1"),
                ("RSA_SHA", "RSASSA-PKCS1"),
                ("SSH-RSA", "RSASSA-PKCS1"),
                ("SHA256WITHRSA", "RSASSA-PKCS1"),
                ("SHA384WITHRSA", "RSASSA-PKCS1"),
                ("SHA512WITHRSA", "RSASSA-PKCS1"),
            ),
        )
    elif primitive == "hash":
        family = _family_from_patterns(
            name,
            (
                ("SHA-1", "SHA-1"),
                ("SHA1", "SHA-1"),
                ("SHA-", "SHA-2"),
                ("SHA2-", "SHA-2"),
                ("SHA256", "SHA-2"),
                ("SHA384", "SHA-2"),
                ("SHA512", "SHA-2"),
                ("SHA3-", "SHA-3"),
                ("SHAKE", "SHA-3"),
                ("RIPEMD-", "RIPEMD"),
            ),
        )
    return family


def _native_algorithm_family(component_name: str, algorithm: dict[str, Any]) -> str | None:
    """Return a schema-enumerated family only for an identified algorithm.

    CycloneDX's native family is intentionally more specific than the primitive.
    Names are the scanner's observed identifiers, while the primitive and the
    parameter set provide the second signal needed to avoid labelling an unknown
    algorithm from a substring coincidence.
    """
    upper_name = component_name.upper()
    family = _NATIVE_ALGORITHM_FAMILIES.get(upper_name)
    if family is None:
        family = _native_family_by_primitive(
            upper_name,
            algorithm.get("primitive"),
            str(algorithm.get("parameterSetIdentifier", "")).upper(),
        )
    return family


def _patch_native_crypto_fields(payload: dict[str, Any]) -> None:
    """Add CycloneDX 1.7 native fields behind the pinned library seam.

    Data flow::

        typed library JSON ──▶ native 1.7 fields
              curve         ──▶ ellipticCurve (registry identifier)
              *Ref pairs    ──▶ relatedCryptographicAssets

    The installed serializer still exposes the deprecated spellings. Keep
    those aliases during the documented serializer transition; consumers read
    the native fields first. Unknown curve text is never fabricated.
    """
    for component in payload.get("components", []):
        crypto = component.get("cryptoProperties", {})
        algorithm = crypto.get("algorithmProperties", {})
        if algorithm.get("primitive") == "kem":
            profile = classify_key_exchange(str(component.get("name", "")))
            if profile is not None and profile.classical_security_level is not None:
                algorithm.setdefault("classicalSecurityLevel", profile.classical_security_level)
        if algorithm.get("primitive") in {"ae", "block-cipher", "stream-cipher", "mac"}:
            # cyclonedx-python-lib currently drops an explicit zero from this field;
            # CycloneDX 1.7.2 defines zero as the valid "no category" sentinel.
            algorithm.setdefault("nistQuantumSecurityLevel", 0)
        native_curve = _NATIVE_CURVE_IDS.get(algorithm.get("curve"))
        component_name = str(component.get("name", ""))
        if native_curve is None and component_name.lower().endswith("secp256k1"):
            native_curve = _NATIVE_CURVE_IDS["secp256k1"]
        if native_curve is not None:
            algorithm["ellipticCurve"] = native_curve
        family = _native_algorithm_family(component_name, algorithm)
        if family is None and component_name.upper().startswith(("EC-", "EC ")):
            family = "ECDSA"
        if family is not None:
            algorithm["algorithmFamily"] = family

        certificate = crypto.get("certificateProperties", {})
        related: list[dict[str, str]] = []
        signature_ref = certificate.get("signatureAlgorithmRef")
        subject_key_ref = certificate.get("subjectPublicKeyRef")
        if isinstance(signature_ref, str):
            related.append({"type": "algorithm", "ref": signature_ref})
        if isinstance(subject_key_ref, str):
            related.append({"type": "publicKey", "ref": subject_key_ref})
        if related:
            certificate["relatedCryptographicAssets"] = related


def _patch_tls_group_fields(payload: dict[str, Any], result: ScanResult) -> None:
    """Add CycloneDX 1.7 TLS named groups omitted by the installed model.

    Data flow (one source of truth):

        tls.negotiation evidence ──▶ protocol/version/suite join
                                  ├─▶ tlsGroups (native CycloneDX field)
                                  ├─▶ tlsSignatureSchemes (native CycloneDX field)
                                  └─▶ remove the same group refs from algorithms

    Legacy-cipher evidence is excluded because its overloaded ``negotiated_group``
    stores the accepted cipher name, not a TLS named group.  This patch is kept
    at the final-byte seam because the pinned library constructor accepts neither
    ``tlsGroups`` nor ``tlsSignatureSchemes``; no QuReddy-only field is emitted.
    """
    groups_by_suite = _tls_groups_by_suite(result)
    signatures_by_suite = _tls_signature_schemes_by_suite(result)
    for component in payload.get("components", []):
        crypto = component.get("cryptoProperties", {})
        if crypto.get("assetType") != "protocol":
            continue
        protocol = crypto.get("protocolProperties", {})
        if protocol.get("type") != "tls":
            continue
        version = component.get("name")
        for suite in protocol.get("cipherSuites", []):
            # The library omits empty arrays, but #909's identity contract is
            # explicit: an unregistered suite has an empty identifiers array.
            suite.setdefault("identifiers", [])
            groups = groups_by_suite.get((version, suite.get("name")), ())
            if groups:
                suite["tlsGroups"] = list(groups)
                group_refs = {algorithm_ref(group) for group in groups}
                suite["algorithms"] = [
                    ref for ref in suite.get("algorithms", []) if ref not in group_refs
                ]
            signatures = signatures_by_suite.get((version, suite.get("name")), ())
            if signatures:
                suite["tlsSignatureSchemes"] = list(signatures)


def _tls_groups_by_suite(result: ScanResult) -> dict[tuple[str, str], tuple[str, ...]]:
    """Collect deterministic TLS named groups by protocol version and suite."""
    grouped: dict[tuple[str, str], set[str]] = {}
    for evidence in result.evidence:
        if (
            evidence.observation_type not in POSITIVE_OBSERVATIONS
            or evidence.evidence_type != "tls.negotiation"
            or evidence.protocol != "tls"
            or evidence.protocol_version is None
            or evidence.cipher_suite is None
            or evidence.negotiated_group is None
        ):
            continue
        suite_name, _ = cipher_suite_identity(evidence.cipher_suite)
        grouped.setdefault((evidence.protocol_version, suite_name), set()).add(
            evidence.negotiated_group
        )
    return {key: tuple(sorted(values)) for key, values in grouped.items()}


def _patch_protocol_related_assets(payload: dict[str, Any]) -> None:
    """Link protocol components to the algorithms represented by their suites."""
    declared = {
        component.get("bom-ref")
        for component in payload.get("components", [])
        if isinstance(component, dict)
    }
    for component in payload.get("components", []):
        crypto = component.get("cryptoProperties", {})
        if crypto.get("assetType") != "protocol":
            continue
        protocol = crypto.get("protocolProperties", {})
        refs: list[dict[str, str]] = []
        for suite in protocol.get("cipherSuites", []):
            values = list(suite.get("algorithms", []))
            values.extend(algorithm_ref(group) for group in suite.get("tlsGroups", []))
            values.extend(algorithm_ref(scheme) for scheme in suite.get("tlsSignatureSchemes", []))
            for ref in values:
                if ref in declared and {"type": "algorithm", "ref": ref} not in refs:
                    refs.append({"type": "algorithm", "ref": ref})
        if refs:
            protocol["relatedCryptographicAssets"] = refs


def _tls_signature_schemes_by_suite(result: ScanResult) -> dict[tuple[str, str], tuple[str, ...]]:
    """Collect observed TLS CertificateVerify schemes by protocol version and suite."""
    grouped: dict[tuple[str, str], set[str]] = {}
    for evidence in result.evidence:
        if (
            evidence.observation_type not in POSITIVE_OBSERVATIONS
            or evidence.evidence_type != "tls.negotiation"
            or evidence.protocol != "tls"
            or evidence.protocol_version is None
            or evidence.cipher_suite is None
            or evidence.handshake_signature is None
        ):
            continue
        suite_name, _ = cipher_suite_identity(evidence.cipher_suite)
        grouped.setdefault((evidence.protocol_version, suite_name), set()).add(
            evidence.handshake_signature
        )
    return {key: tuple(sorted(values)) for key, values in grouped.items()}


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
