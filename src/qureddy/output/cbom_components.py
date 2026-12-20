# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""CycloneDX crypto-asset component builders for the CBOM.

The algorithm/cipher-suite/protocol/certificate cryptographic-asset
components QuReddy positively observed, plus their classification profiles.
Split out of ``cbom.py`` to keep that module under the file-size ceiling;
the rendered CBOM is unchanged (#171).

Projection preserves observation before classification:

    ScanResult evidence
    ├── cipher suite → ciphers.py → AlgorithmProperties
    │   ├── known strength  → classicalSecurityLevel
    │   ├── known primitive  → primitive
    │   └── unknown suite   → component retained, strength omitted,
    │                         primitive = unknown
    ├── key exchange → key-exchange classifier → AlgorithmProperties
    └── signature    → signature classifier → AlgorithmProperties

CBOM outputs:

    cipher classification
    ├── AlgorithmProperties.primitive
    ├── AlgorithmProperties.classicalSecurityLevel, when sourced
    └── legacy weak finding/component verdict, when a marker matches

Unknown cipher classification remains a CBOM component. Unrated strength leaves
`classicalSecurityLevel` absent. This adapter owns projection; ciphers.py owns classification.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CertificateProperties,
    CryptoAssetType,
    CryptoFunction,
    CryptoPrimitive,
    CryptoProperties,
)

from qureddy.core.algorithm_profile import classify_key_exchange, classify_signature_algorithm
from qureddy.core.certificate import parse_openssl_date
from qureddy.core.crypto_strength import classical_security_level_for_kex
from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE
from qureddy.output.cbom_assets import (
    add_algorithm_assets,
    add_algorithm_component,
    add_provides_edge,
    algorithm_ref,
    project_kex_algorithm_properties,
)
from qureddy.output.cbom_cipher import (
    cipher_algorithm_properties,
    decompose_cipher_suite,
    hash_algorithm_properties,
)
from qureddy.output.cbom_protocol import _bare_protocol_version  # noqa: F401
from qureddy.output.cbom_public_key import add_public_key_component, classify_public_key
from qureddy.output.tls13_suites import is_accepted_tls13_suite, is_tls13_suite_probe

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.certificate import CertificateObservation
    from qureddy.core.models import Evidence, ScanResult

CERTIFICATE_REF = "crypto/certificate/leaf"
SELF_SIGNED_PROPERTY = "qureddy:certificate.is_self_signed"
PUBLIC_KEY_SHA256_PROPERTY = "qureddy:pubkey.sha256"
ISSUER_KEY_ID_PROPERTY = "qureddy:issuer.keyid"
CERTIFICATE_ROLE_PROPERTY = "qureddy:certificate.role"
CERTIFICATE_SOURCE_PROPERTY = "qureddy:certificate.source"
# Evidence types handled by dedicated emitters (SSH host keys/KEX/cipher/MAC in cbom_ssh;
# legacy TLS ciphers in cbom_legacy), skipped by the generic algorithm emitter so no bom-ref
# is emitted twice and each keeps its specialized classification.
_SPECIALIZED_EVIDENCE_TYPES = frozenset(
    {
        WALLET_SIGNATURE_EVIDENCE,
        "ssh.hostkey",
        "ssh.kex",
        "ssh.kex.weak",
        "ssh.cipher",
        "ssh.mac",
        "ssh.compression",
        "tls.legacy.cipher",
        "ike.cipher",
        "ike.dh_group",
        "ike.prf",
        "ike.integrity",
    }
)


def add_algorithm_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> dict[str, str]:
    """Add one cryptographic asset per unique positively observed TLS group.

    SSH evidence gets its own SSH-specific classified components (host keys are
    signature primitives, #143; KEX groups need SSH KEX-name classification, #241/#242),
    so this shared TLS-oriented emitter skips SSH evidence types — nothing is emitted
    twice under the same bom-ref.
    """
    return add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=lambda e: (
            e.negotiated_group if e.evidence_type not in _SPECIALIZED_EVIDENCE_TYPES else None
        ),
        algorithm_properties=key_exchange_algorithm_properties,
    )


def add_cipher_suite_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> dict[str, str]:
    """Emit the constituent algorithms packed into each observed TLS suite (#806).

    A packed suite is not itself a primitive. Emit its key-exchange,
    authentication, bulk-cipher, and digest constituents so consumers can
    classify each primitive independently. Unknown suites remain opaque and
    lossless. The returned map lets protocol ``cipherSuites[].algorithms``
    point at the same constituent components.
    """
    refs: dict[str, str] = {}
    roles = (
        ("key_exchange", lambda name: _suite_key_exchange_properties_for_result(name, result)),
        ("authentication", signature_algorithm_properties),
        ("cipher", cipher_algorithm_properties),
        ("digest", hash_algorithm_properties),
    )
    for role, properties in roles:
        refs.update(
            add_algorithm_assets(
                bom,
                result,
                provides_edges,
                select=_select_suite_role(role),
                algorithm_properties=properties,
            )
        )
    refs.update(
        add_algorithm_assets(
            bom,
            result,
            provides_edges,
            select=_opaque_suite,
            algorithm_properties=cipher_algorithm_properties,
        )
    )
    return refs


def _suite_name(evidence: Evidence) -> str | None:
    """Return a suite spelling from TLS evidence, excluding legacy cipher assets."""
    if evidence.evidence_type == "tls.legacy.cipher":
        return None
    if is_tls13_suite_probe(evidence) and not is_accepted_tls13_suite(evidence):
        return None
    return evidence.cipher_suite


def _suite_part(evidence: Evidence, role: str) -> str | None:
    suite = _suite_name(evidence)
    if suite is None:
        return None
    parts = decompose_cipher_suite(suite)
    return parts.for_role(role) if parts is not None else None


def _select_suite_role(role: str) -> Callable[[Evidence], str | None]:
    """Return a typed selector for one decomposed suite role."""
    return lambda evidence: _suite_part(evidence, role)


def _opaque_suite(evidence: Evidence) -> str | None:
    suite = _suite_name(evidence)
    if suite is None or decompose_cipher_suite(suite) is not None:
        return None
    return suite


def _suite_key_exchange_properties(
    name: str, classical_security_level: int | None = None
) -> AlgorithmProperties:
    """Describe suite key establishment without inventing a negotiated group."""
    primitive = CryptoPrimitive.PKE if name == "RSA-PKE" else CryptoPrimitive.KEY_AGREE
    functions = (
        [CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE]
        if primitive is CryptoPrimitive.PKE
        else [CryptoFunction.KEYGEN]
    )
    return AlgorithmProperties(
        primitive=primitive,
        classical_security_level=classical_security_level,
        crypto_functions=functions,
        nist_quantum_security_level=0,
    )


def _suite_key_exchange_properties_for_result(name: str, result: ScanResult) -> AlgorithmProperties:
    """Classify a packed-suite KEX from the measured legacy handshake group size."""
    strengths = [
        classical_security_level_for_kex(name, evidence.key_bits)
        for evidence in result.evidence
        if evidence.evidence_type == "tls.legacy.cipher"
        and _legacy_suite_key_exchange(evidence) == name
    ]
    measured = [strength for strength in strengths if strength is not None]
    return _suite_key_exchange_properties(name, min(measured) if measured else None)


def _legacy_suite_key_exchange(evidence: Evidence) -> str | None:
    """Return the packed-suite KEX name from legacy TLS evidence."""
    suite = evidence.cipher_suite or evidence.negotiated_group
    parts = decompose_cipher_suite(suite) if suite else None
    return parts.key_exchange if parts is not None else None


def key_exchange_algorithm_properties(group: str) -> AlgorithmProperties | None:
    """Return a fresh AlgorithmProperties for a known group, else None (#146).

    A fresh instance per call keeps CycloneDX's mutable model out of shared module state.
    """
    spec = classify_key_exchange(group)
    if spec is None:
        return None
    return project_kex_algorithm_properties(spec)


_SIGNATURE_FUNCTIONS = (CryptoFunction.SIGN, CryptoFunction.VERIFY)


def signature_algorithm_properties(
    name: str, classical_security_level: int | None = None
) -> AlgorithmProperties | None:
    """Classify a certificate or host-key signature algorithm (#177, #201).

    Every signature is the SIGNATURE primitive with sign/verify functions. ML-DSA
    (FIPS 204) and SLH-DSA (FIPS 205) each carry their NIST security category
    (from cert_sig's single classification table); a classical signature (ECDSA,
    RSA, EdDSA, DSA) has no post-quantum resistance and carries CycloneDX level 0.
    A name we can't classify keeps a minimal algorithmProperties rather than
    fabricating a level. The PQC check runs before the classical-marker scan
    because both ML-DSA and SLH-DSA names contain the classical substring ``dsa``.
    """
    profile = classify_signature_algorithm(name)
    if profile is None:
        return None
    effective_classical_level = profile.classical_security_level
    if (
        effective_classical_level is None
        and profile.nist_quantum_security_level == 0
        and classical_security_level is not None
    ):
        # A certificate signature's strength is the strength of the key that
        # verifies it. The signature scheme name alone does not encode an RSA
        # key size, so only the linked certificate key may supply this value.
        effective_classical_level = classical_security_level
    return AlgorithmProperties(
        primitive=CryptoPrimitive(profile.primitive),
        parameter_set_identifier=profile.parameter_set_identifier,
        crypto_functions=list(_SIGNATURE_FUNCTIONS),
        classical_security_level=effective_classical_level,
        nist_quantum_security_level=profile.nist_quantum_security_level,
    )


def _add_signature_algorithm_component(
    bom: Bom,
    signature_algorithm: str,
    provides_edges: dict[str, list[str]],
    classical_security_level: int | None = None,
) -> BomRef | None:
    """One cryptographic-asset component for the certificate's signature algorithm.

    Mirrors `add_algorithm_components`'s per-negotiated-group pattern —
    same reasoning: `signature_algorithm_ref` on `CertificateProperties`
    is typed `Optional[BomRef]`, a reference to a separate component, not
    a free-text string (confirmed via `inspect.signature`). Returns None
    for the "UNKNOWN" placeholder `cert_probe.py` emits when the `-text`
    output has no matching line, rather than emitting a fake component.
    """
    if signature_algorithm == "UNKNOWN":
        return None
    return add_algorithm_component(
        bom,
        name=signature_algorithm,
        ref=algorithm_ref(signature_algorithm),
        algorithm_properties=signature_algorithm_properties(
            signature_algorithm, classical_security_level
        ),
        provides_edges=provides_edges,
    )


def _certificate_component_properties(certificate: CertificateObservation) -> list[Property]:
    """Build namespaced certificate properties without extending CycloneDX models."""
    properties = [
        Property(
            name=SELF_SIGNED_PROPERTY,
            value=(
                "unknown"
                if certificate.is_self_signed is None
                else str(certificate.is_self_signed).lower()
            ),
        )
    ]
    if certificate.chain:
        properties.extend(
            Property(name=f"qureddy:certificate.chain.{key}", value=str(value))
            for key, value in certificate.chain.model_dump().items()
        )
    if certificate.certificate_role is not None:
        properties.append(
            Property(name=CERTIFICATE_ROLE_PROPERTY, value=certificate.certificate_role)
        )
    if certificate.source_path is not None:
        properties.append(Property(name=CERTIFICATE_SOURCE_PROPERTY, value=certificate.source_path))
    if certificate.public_key_sha256 is not None:
        properties.append(
            Property(name=PUBLIC_KEY_SHA256_PROPERTY, value=certificate.public_key_sha256)
        )
    if certificate.authority_key_identifier is not None:
        properties.append(
            Property(name=ISSUER_KEY_ID_PROPERTY, value=certificate.authority_key_identifier)
        )
    return properties


def add_certificate_component(
    bom: Bom,
    certificate: CertificateObservation,
    provides_edges: dict[str, list[str]],
    *,
    certificate_ref: str | None = None,
) -> None:
    """One certificate component from a real fetched+parsed cert (cert_probe.py).

    Emits two linked algorithm assets: the CA/issuer signature *over* the cert
    (``signatureAlgorithmRef``) and the cert's own subject public key
    (``subjectPublicKeyRef``, #313) — the quantum-relevant leaf key, classified via the
    shared protocol-agnostic ``add_public_key_component`` (which SSH host keys reuse in
    #291). Either ref stays unset when its algorithm is unclassifiable rather than pointing
    at a fabricated component. The installed library model does not expose CycloneDX 1.7's
    native ``certificateProperties.serialNumber`` field, so the final-byte patch adds it
    after typed serialization.
    """
    ref = certificate_ref or certificate_component_ref(certificate)
    # #343: emit the subject key first so that when a fully-PQ cert's signature and subject key
    # are the same algorithm (ML-DSA-87 sig + ML-DSA-87 key), the one shared, deduped asset
    # keeps the subject key's readiness verdict; the signature ref then reuses it.
    subject_key_ref = add_public_key_component(
        bom, certificate.public_key_algorithm, certificate.public_key_bits, provides_edges
    )
    signer = (
        classify_public_key(certificate.public_key_algorithm, certificate.verified_signer_bits)
        if certificate.verified_signer_bits is not None
        else None
    )
    sig_alg_ref = _add_signature_algorithm_component(
        bom,
        certificate.signature_algorithm,
        provides_edges,
        signer.properties.classical_security_level if signer is not None else None,
    )
    bom.components.add(
        Component(
            name=certificate.subject,
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=ref,
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.CERTIFICATE,
                certificate_properties=CertificateProperties(
                    subject_name=certificate.subject,
                    issuer_name=certificate.issuer,
                    certificate_format="X.509",
                    not_valid_before=parse_openssl_date(certificate.not_before),
                    not_valid_after=parse_openssl_date(certificate.not_after),
                    signature_algorithm_ref=sig_alg_ref,
                    subject_public_key_ref=subject_key_ref,
                ),
            ),
            properties=_certificate_component_properties(certificate),
        )
    )
    add_provides_edge(provides_edges, ref)


def certificate_component_ref(certificate: CertificateObservation) -> str:
    """Return a stable ref, retaining the live TLS leaf ref for compatibility."""
    if certificate.chain and certificate.chain.wire_index:
        return f"crypto/certificate/chain-{certificate.chain.wire_index}"
    if certificate.source_path is None:
        return CERTIFICATE_REF
    role = certificate.certificate_role or "certificate"
    digest = hashlib.sha256(certificate.source_path.encode("utf-8")).hexdigest()[:16]
    # Block zero retains the existing identity of all single-certificate files.
    suffix = f"-block-{certificate.source_block}" if certificate.source_block else ""
    return f"crypto/certificate/{role}-{digest}{suffix}"
