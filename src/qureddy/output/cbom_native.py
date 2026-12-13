# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CycloneDX 1.7 final-byte patches for the pinned Python model."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.errors import CbomError
from qureddy.core.tls_cipher_suites import cipher_suite_identity
from qureddy.output.cbom_assets import (
    ENDPOINT_REF,
    POSITIVE_OBSERVATIONS,
    algorithm_ref,
)
from qureddy.output.cbom_components import CERTIFICATE_REF
from qureddy.output.cbom_findings import finding_annotations
from qureddy.output.cbom_metadata import evidence_occurrences

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult


def _apply_native_to_component(
    component: dict[str, Any],
    occurrences: dict[str, list[dict[str, str]]],
    verdicts: dict[str, list[dict[str, str]]],
) -> None:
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
    """Keep annotation subjects valid when a finding has no emitted asset."""
    real_refs = {ENDPOINT_REF} | {c.get("bom-ref") for c in payload.get("components", [])}
    for annotation in annotations:
        annotation["subjects"] = [
            ref if ref in real_refs else ENDPOINT_REF for ref in annotation["subjects"]
        ]
    payload["annotations"] = annotations


def attach_native_findings(
    payload: dict[str, Any], result: ScanResult, *, reproducible: bool
) -> None:
    """Attach native occurrences, verdict properties, and annotations."""
    occurrences = evidence_occurrences(result, reproducible=reproducible)
    annotations, verdicts = finding_annotations(result, reproducible=reproducible)
    endpoint = payload.get("metadata", {}).get("component")
    if endpoint:
        _apply_native_to_component(endpoint, occurrences, verdicts)
    for component in payload.get("components", []):
        _apply_native_to_component(component, occurrences, verdicts)
    if annotations:
        _reanchor_annotations(payload, annotations)


def assert_library_serialization_shape(payload: dict[str, Any], has_certificate: bool) -> None:
    """Fail closed if the pinned library's intermediate JSON shape changes."""
    dependencies = payload.get("dependencies", [])
    components = payload.get("components", [])
    _assert_library_collections(dependencies, components)
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("component"), dict):
        raise CbomError("cyclonedx-python-lib JSON shape changed: metadata.component")
    if has_certificate:
        _assert_certificate_shape(components)


def _assert_library_collections(dependencies: Any, components: Any) -> None:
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
    certificate = next(
        (item for item in components if item.get("bom-ref") == CERTIFICATE_REF), None
    )
    if not isinstance(certificate, dict):
        raise CbomError("cyclonedx-python-lib JSON shape changed: certificate component")
    crypto = certificate.get("cryptoProperties")
    if not isinstance(crypto, dict) or not isinstance(crypto.get("certificateProperties"), dict):
        raise CbomError("cyclonedx-python-lib JSON shape changed: certificateProperties")


def patch_provides_edges(payload: dict[str, Any], provides_edges: dict[str, list[str]]) -> None:
    """Add the endpoint's native CycloneDX 1.7 ``provides`` edges."""
    for dependency in payload.get("dependencies", []):
        ref = dependency.get("ref")
        if ref in provides_edges:
            dependency["provides"] = sorted(set(provides_edges[ref]))


def patch_certificate_serial(payload: dict[str, Any], certificate_serial: str) -> None:
    """Patch the certificate serial field absent from the pinned model."""
    certificate = next(
        component
        for component in payload["components"]
        if component.get("bom-ref") == CERTIFICATE_REF
    )
    certificate["cryptoProperties"]["certificateProperties"]["serialNumber"] = certificate_serial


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
    "DSS": "DSA",
    "DSA": "DSA",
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
    return next((family for marker, family in patterns if marker in name), None)


def _native_family_by_primitive(name: str, primitive: str | None, parameter_set: str) -> str | None:
    """Resolve CycloneDX's closed algorithm-family vocabulary conservatively."""
    if primitive == "kem" and parameter_set.startswith("ML-KEM-"):
        return "ML-KEM"
    resolvers = {
        "key-agree": _key_agree_family,
        "pke": _pke_family,
        "signature": _signature_family,
        "hash": _hash_family,
    }
    if primitive in {"ae", "block-cipher", "stream-cipher"}:
        return _family_from_patterns(
            name,
            (("AES", "AES"), ("3DES", "3DES"), ("DES-CBC3", "3DES"), ("CHACHA20", "ChaCha20")),
        )
    if primitive == "mac":
        return "HMAC" if name.startswith("HMAC-") else None
    resolver = resolvers.get(primitive or "")
    return resolver(name) if resolver is not None else None


def _key_agree_family(name: str) -> str | None:
    return _family_from_patterns(
        name,
        (
            ("ECDH-", "ECDH"),
            ("ECDHE", "ECDH"),
            ("ECDH", "ECDH"),
            ("CURVE25519", "ECDH"),
            ("CURVE448", "ECDH"),
            ("X25519", "ECDH"),
            ("X448", "ECDH"),
            ("DIFFIE-HELLMAN-", "FFDH"),
            ("DHE", "FFDH"),
            ("DH", "FFDH"),
        ),
    )


def _pke_family(name: str) -> str | None:
    return "RSAES-PKCS1" if name in {"RSA", "RSA-PKE", "RSAENCRYPTION"} else None


def _signature_family(name: str) -> str | None:
    return _family_from_patterns(
        name,
        (
            ("ECDSA-", "ECDSA"),
            ("ECDSA_", "ECDSA"),
            ("RSA", "RSASSA-PKCS1"),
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


def _hash_family(name: str) -> str | None:
    return _family_from_patterns(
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


def _native_algorithm_family(component_name: str, algorithm: dict[str, Any]) -> str | None:
    family = _NATIVE_ALGORITHM_FAMILIES.get(component_name.upper())
    return family or _native_family_by_primitive(
        component_name.upper(),
        algorithm.get("primitive"),
        str(algorithm.get("parameterSetIdentifier", "")).upper(),
    )


def patch_native_crypto_fields(payload: dict[str, Any]) -> None:
    """Patch native algorithm, curve, family, and certificate relations."""
    for component in payload.get("components", []):
        crypto = component.get("cryptoProperties", {})
        algorithm = crypto.get("algorithmProperties", {})
        _patch_algorithm_properties(component, algorithm)
        certificate = crypto.get("certificateProperties")
        if isinstance(certificate, dict):
            _patch_certificate_relations(certificate)


def _patch_algorithm_properties(component: dict[str, Any], algorithm: dict[str, Any]) -> None:
    component_name = str(component.get("name", ""))
    _patch_kem_security(component_name, algorithm)
    _patch_symmetric_security(algorithm)
    _patch_curve(component_name, algorithm)
    _patch_algorithm_family(component_name, algorithm)


def _patch_kem_security(component_name: str, algorithm: dict[str, Any]) -> None:
    if algorithm.get("primitive") != "kem":
        return
    profile = classify_key_exchange(component_name)
    if profile is not None and profile.classical_security_level is not None:
        algorithm.setdefault("classicalSecurityLevel", profile.classical_security_level)


def _patch_symmetric_security(algorithm: dict[str, Any]) -> None:
    if algorithm.get("primitive") in {"ae", "block-cipher", "stream-cipher", "mac"}:
        algorithm.setdefault("nistQuantumSecurityLevel", 0)


def _patch_curve(component_name: str, algorithm: dict[str, Any]) -> None:
    curve = algorithm.get("curve")
    native_curve = _NATIVE_CURVE_IDS.get(curve) if isinstance(curve, str) else None
    if native_curve is None and component_name.lower().endswith("secp256k1"):
        native_curve = _NATIVE_CURVE_IDS["secp256k1"]
    if native_curve is not None:
        algorithm["ellipticCurve"] = native_curve


def _patch_algorithm_family(component_name: str, algorithm: dict[str, Any]) -> None:
    family = _native_algorithm_family(component_name, algorithm)
    if family is None and component_name.upper().startswith(("EC-", "EC ")):
        family = "ECDSA"
    if family is not None:
        algorithm["algorithmFamily"] = family


def _patch_certificate_relations(certificate: dict[str, Any]) -> None:
    related: list[dict[str, str]] = []
    signature_ref = certificate.get("signatureAlgorithmRef")
    subject_key_ref = certificate.get("subjectPublicKeyRef")
    if isinstance(signature_ref, str):
        related.append({"type": "algorithm", "ref": signature_ref})
    if isinstance(subject_key_ref, str):
        related.append({"type": "publicKey", "ref": subject_key_ref})
    if related:
        certificate["relatedCryptographicAssets"] = related


def _tls_groups_by_suite(result: ScanResult) -> dict[tuple[str, str], tuple[str, ...]]:
    grouped: dict[tuple[str, str], set[str]] = {}
    for evidence in result.evidence:
        if (
            evidence.observation_type in POSITIVE_OBSERVATIONS
            and evidence.evidence_type == "tls.negotiation"
            and evidence.protocol == "tls"
            and evidence.protocol_version is not None
            and evidence.cipher_suite is not None
            and evidence.negotiated_group is not None
        ):
            suite_name, _ = cipher_suite_identity(evidence.cipher_suite)
            grouped.setdefault((evidence.protocol_version, suite_name), set()).add(
                evidence.negotiated_group
            )
    return {key: tuple(sorted(values)) for key, values in grouped.items()}


def _tls_signature_schemes_by_suite(result: ScanResult) -> dict[tuple[str, str], tuple[str, ...]]:
    grouped: dict[tuple[str, str], set[str]] = {}
    for evidence in result.evidence:
        if (
            evidence.observation_type in POSITIVE_OBSERVATIONS
            and evidence.evidence_type == "tls.negotiation"
            and evidence.protocol == "tls"
            and evidence.protocol_version is not None
            and evidence.cipher_suite is not None
            and evidence.handshake_signature is not None
        ):
            suite_name, _ = cipher_suite_identity(evidence.cipher_suite)
            grouped.setdefault((evidence.protocol_version, suite_name), set()).add(
                evidence.handshake_signature
            )
    return {key: tuple(sorted(values)) for key, values in grouped.items()}


def patch_tls_group_fields(payload: dict[str, Any], result: ScanResult) -> None:
    """Patch TLS named groups and signature schemes into each suite."""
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


def patch_protocol_related_assets(
    payload: dict[str, Any], result: ScanResult | None = None
) -> None:
    """Link protocol observations to their emitted algorithm assets."""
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
        refs = _protocol_related_refs(protocol.get("cipherSuites", []), declared)
        if protocol.get("type") == "ike" and result is not None:
            ike_refs = _ike_protocol_related_refs(protocol.get("version"), result, declared)
            refs.extend(relation for relation in ike_refs if relation not in refs)
        if refs:
            protocol["relatedCryptographicAssets"] = refs


def _protocol_related_refs(suites: Any, declared: set[Any]) -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    for suite in suites:
        values = list(suite.get("algorithms", []))
        values.extend(algorithm_ref(group) for group in suite.get("tlsGroups", []))
        values.extend(algorithm_ref(scheme) for scheme in suite.get("tlsSignatureSchemes", []))
        for ref in values:
            relation = {"type": "algorithm", "ref": ref}
            if ref in declared and relation not in refs:
                refs.append(relation)
    return refs


def _ike_protocol_related_refs(
    protocol_version: Any, result: ScanResult, declared: set[Any]
) -> list[dict[str, str]]:
    """Return emitted IKE transform assets observed for one protocol version."""
    refs: list[dict[str, str]] = []
    for evidence in result.evidence:
        if (
            evidence.observation_type not in POSITIVE_OBSERVATIONS
            or evidence.protocol != "ike"
            or evidence.protocol_version is None
            or evidence.algorithm is None
            or evidence.evidence_type
            not in {"ike.cipher", "ike.prf", "ike.integrity", "ike.dh_group"}
            or _ike_version(evidence.protocol_version) != protocol_version
        ):
            continue
        ref = algorithm_ref(evidence.algorithm)
        if ref in declared:
            relation = {"type": "algorithm", "ref": ref}
            if relation not in refs:
                refs.append(relation)
    return refs


def _ike_version(protocol_version: str) -> str:
    """Convert the evidence spelling (``IKEv2``) to CycloneDX's bare version."""
    if protocol_version.startswith("IKEv"):
        return f"{protocol_version.removeprefix('IKEv')}.0"
    return protocol_version
