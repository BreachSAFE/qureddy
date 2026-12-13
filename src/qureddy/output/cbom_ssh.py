# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""SSH-specific CycloneDX crypto-asset emission for the CBOM (#143).

Split out of ``cbom_components`` to keep that module under the file-size ceiling.
SSH host keys are signature algorithms, not KEX groups, so ``add_algorithm_components``
deliberately skips ``ssh.*`` evidence and these emitters handle it — each through the one
shared ``add_algorithm_assets`` loop (#288), differing only in which evidence they select
and how they classify the algorithmProperties.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CryptoFunction,
    CryptoPrimitive,
)

from qureddy.core import ssh_algorithms
from qureddy.output.cbom_assets import add_algorithm_assets, select_by_evidence_type, verdict_pairs
from qureddy.output.cbom_cipher import (
    cipher_algorithm_properties,
    cipher_primitive,
    mac_algorithm_properties,
)
from qureddy.output.cbom_components import signature_algorithm_properties

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom
    from cyclonedx.model.component import Component

    from qureddy.core.models import ScanResult


def add_ssh_server_identity_properties(endpoint: Component, result: ScanResult) -> None:
    """Copy the typed SSH server identity onto the CBOM endpoint component."""
    identities = [e for e in result.evidence if e.evidence_type == "ssh.server"]
    if not identities:
        return
    identity = identities[0]
    if identity.server_software is not None:
        endpoint.properties.add(
            Property(name="qureddy:ssh.server.software", value=identity.server_software)
        )
    if identity.server_version is not None:
        endpoint.properties.add(
            Property(name="qureddy:ssh.server.version", value=identity.server_version)
        )


# CycloneDX cryptoFunctions per KEX primitive: a KEM does keygen/encapsulate/
# decapsulate; a Diffie-Hellman/ECDH key-agreement does keygen; RSA key transport
# (PKE) encapsulates/decapsulates a transported key.
_CRYPTO_FUNCTIONS: dict[str, list[CryptoFunction]] = {
    "kem": [CryptoFunction.KEYGEN, CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE],
    "key-agree": [CryptoFunction.KEYGEN],
    "pke": [CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE],
}


def ssh_kex_algorithm_properties(name: str) -> AlgorithmProperties | None:
    """Structured algorithmProperties for one SSH KEX group (#241).

    A PQ hybrid/standalone KEX (``mlkem768x25519-sha256``, ``mlkem768nistp256-sha256``,
    ``sntrup761x25519-sha512``, the kyber/AWS/OQS variants) becomes the KEM primitive
    carrying its ``nistQuantumSecurityLevel`` so the one PQ-relevant asset is no longer a
    bare component; a classical group is honest key-agreement/key-transport without
    a fabricated NIST category.
    An unclassifiable name keeps a minimal (empty) algorithmProperties rather than a
    fabricated primitive/level. Classification (name -> primitive/level) lives in the SSH
    ``classify`` module; this only maps it onto the CycloneDX model.
    """
    spec = ssh_algorithms.classify_kex(name)
    if spec is None:
        return None
    return AlgorithmProperties(
        primitive=CryptoPrimitive(spec.primitive),
        parameter_set_identifier=spec.parameter_set_identifier,
        curve=spec.curve,
        classical_security_level=spec.classical_security_level,
        crypto_functions=_CRYPTO_FUNCTIONS[spec.primitive],
        nist_quantum_security_level=spec.nist_quantum_security_level,
    )


def _verdict_properties(readiness: str, severity: str) -> list[Property]:
    """Build the same producer verdict properties used by the TLS legacy emitter."""
    return [Property(name=key, value=value) for key, value in verdict_pairs(readiness, severity)]


def _ssh_kex_verdict(name: str) -> list[Property]:
    """Classify an SSH KEX asset without upgrading an unknown name."""
    if ssh_algorithms.weak_kex((name,)):
        return _verdict_properties("classically_weak", "high")
    if ssh_algorithms.is_pq_hybrid_kex(name):
        # SSH KEXINIT proves offer, not negotiated use. Match the scanner's
        # finding posture and avoid a contradictory second verdict property.
        return _verdict_properties("transitional_hybrid", "info")
    if ssh_algorithms.classify_kex(name) is not None:
        return _verdict_properties("quantum_vulnerable", "low")
    return []


def _ssh_host_key_verdict(name: str) -> list[Property]:
    """Classify an SSH host-key asset with the shared signature facts."""
    if ssh_algorithms.weak_host_key_note(name) is not None:
        return _verdict_properties("classically_weak", "high")
    profile = ssh_algorithms.classify_offered_algorithm("ssh.hostkey", name)
    if profile is None:
        return []
    readiness = (
        "quantum_safe" if (profile.nist_quantum_security_level or 0) > 0 else "quantum_vulnerable"
    )
    return _verdict_properties(readiness, "low")


def _ssh_cipher_verdict(name: str) -> list[Property]:
    """Classify an SSH cipher asset with the TLS legacy parity contract."""
    if ssh_algorithms.weak_cipher_note(name) is not None:
        return _verdict_properties("classically_weak", "high")
    if cipher_primitive(name).value == "unknown":
        return []
    return _verdict_properties("quantum_vulnerable", "low")


def _ssh_mac_verdict(name: str) -> list[Property]:
    """Classify an SSH MAC asset; all known MACs are classical primitives."""
    if ssh_algorithms.weak_mac_note(name) is not None:
        return _verdict_properties("classically_weak", "high")
    return _verdict_properties("quantum_vulnerable", "low")


def ssh_compression_algorithm_properties(name: str) -> AlgorithmProperties:
    """Classify SSH compression without treating it as a cipher."""
    primitive = (
        CryptoPrimitive.OTHER
        if name in {"none", "zlib", "zlib@openssh.com"}
        else CryptoPrimitive.UNKNOWN
    )
    return AlgorithmProperties(primitive=primitive)


def _ssh_compression_properties(name: str) -> list[Property]:
    """Attach an explicit no-compression note or an unknown classification."""
    if name == "none":
        return [Property(name="qureddy:ssh.compression", value="none")]
    if name not in {"zlib", "zlib@openssh.com"}:
        return [Property(name="qureddy:ssh.compression", value="unknown")]
    return []


def add_ssh_kex_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Emit one crypto-asset component per offered SSH KEX group (#241/#242).

    The SSH scanner records every offered KEX group as ``ssh.kex`` evidence with the
    group name in ``negotiated_group``; a classical-only endpoint inventories its
    classical groups and a hybrid endpoint keeps its classical groups alongside the PQ
    one, each carrying the strongest observation seen.
    """
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_by_evidence_type("ssh.kex"),
        algorithm_properties=ssh_kex_algorithm_properties,
        extra_properties=_ssh_kex_verdict,
    )


def add_ssh_host_key_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Emit each observed SSH host-key algorithm as a signature crypto asset (#143).

    The SSH scanner records every offered host-key algorithm as ``ssh.hostkey`` evidence;
    ``add_algorithm_components`` skips those (host keys are signature algorithms, not KEX
    groups), so without this the CBOM dropped the most security-relevant SSH signal. Each
    host key is classified with the shared signature classifier — every current classical
    host-key family carries CycloneDX level 0 (none of the NIST categories are met).
    """
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_by_evidence_type("ssh.hostkey"),
        algorithm_properties=signature_algorithm_properties,
        extra_properties=_ssh_host_key_verdict,
    )


def add_ssh_transport_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Emit each offered SSH cipher and MAC as a crypto asset (#243).

    The SSH KEXINIT carries encryption (cipher) and MAC name-lists the scanner records as
    ``ssh.cipher`` / ``ssh.mac`` evidence; ``add_algorithm_components`` skips those SSH
    evidence types. The cipher primitive comes from the shared classifier; classical
    transport algorithms carry CycloneDX level 0 where their algorithm profile is known.
    """
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_by_evidence_type("ssh.cipher"),
        algorithm_properties=cipher_algorithm_properties,
        extra_properties=_ssh_cipher_verdict,
    )
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_by_evidence_type("ssh.mac"),
        algorithm_properties=mac_algorithm_properties,
        extra_properties=_ssh_mac_verdict,
    )
    add_algorithm_assets(
        bom,
        result,
        provides_edges,
        select=select_by_evidence_type("ssh.compression"),
        algorithm_properties=ssh_compression_algorithm_properties,
        extra_properties=_ssh_compression_properties,
        ref_factory=lambda name: f"crypto/algorithm/ssh-compression-{name.lower()}",
    )
