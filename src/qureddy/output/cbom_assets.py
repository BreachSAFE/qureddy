# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared crypto-asset emitter core for the CBOM (#288).

One collect -> dedup-by-strongest-observation -> emit loop that every algorithm-asset
emitter (TLS groups and cipher suites; SSH KEX / host-key / cipher / MAC) calls, so TLS
and SSH emit assets through identical machinery. Protocol-specific classification
(name -> algorithmProperties) and evidence selection are supplied by the caller.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CryptoAssetType,
    CryptoFunction,
    CryptoPrimitive,
    CryptoProperties,
)

from qureddy.core.crypto_oids import algorithm_oid
from qureddy.core.models import ObservationType
from qureddy.core.nist_ir_8547 import transition_for_algorithm

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.algorithm_profile import AlgorithmProfile
    from qureddy.core.models import Evidence, ScanResult

ENDPOINT_REF = "endpoint"
ALGORITHM_FUNCTIONS = MappingProxyType(
    {
        "hash": (CryptoFunction.DIGEST,),
        "kem": (CryptoFunction.KEYGEN, CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE),
        "combiner": (
            CryptoFunction.KEYGEN,
            CryptoFunction.ENCAPSULATE,
            CryptoFunction.DECAPSULATE,
        ),
        "key-agree": (CryptoFunction.KEYGEN,),
        "pke": (CryptoFunction.ENCAPSULATE, CryptoFunction.DECAPSULATE),
    }
)


def project_kex_algorithm_properties(profile: AlgorithmProfile) -> AlgorithmProperties:
    """Project one shared TLS/SSH KEX profile into a fresh CycloneDX model."""
    primitive = "combiner" if profile.is_hybrid else profile.primitive
    return AlgorithmProperties(
        primitive=CryptoPrimitive(primitive),
        parameter_set_identifier=profile.parameter_set_identifier,
        curve=profile.curve,
        classical_security_level=profile.classical_security_level,
        crypto_functions=list(ALGORITHM_FUNCTIONS[primitive]),
        nist_quantum_security_level=profile.nist_quantum_security_level,
    )


def add_provides_edge(provides_edges: dict[str, list[str]], ref: str) -> None:
    """Record that the scanned endpoint provides one CBOM component reference."""
    provides_edges.setdefault(ENDPOINT_REF, []).append(ref)


def algorithm_ref(name: str) -> str:
    """Return the bom-ref for an algorithm crypto-asset.

    One grammar shared by every emitter and the metadata/annotation layer (#315), so a ref
    and the component it points at cannot disagree on casing or prefix.
    """
    return f"crypto/algorithm/{name.lower()}"


def ssh_compression_ref(name: str) -> str:
    """Return the namespaced bom-ref used for SSH compression assets."""
    return f"crypto/algorithm/ssh-compression-{name.lower()}"


def protocol_ref(protocol: str, version: str) -> str:
    """The bom-ref for a protocol crypto-asset, e.g. ``crypto/protocol/tls-1.3`` (#315)."""
    return f"crypto/protocol/{protocol}-{version.lower()}"


def select_by_evidence_type(*evidence_types: str) -> Callable[[Evidence], str | None]:
    """Build a ``select`` that yields ``negotiated_group`` only for the given evidence type(s).

    For SSH offers use ``select_capability_by_evidence_type`` to preserve the
    distinction between an advertised algorithm and a selected exchange.
    """
    allowed = frozenset(evidence_types)
    return lambda evidence: evidence.negotiated_group if evidence.evidence_type in allowed else None


def select_capability_by_evidence_type(*evidence_types: str) -> Callable[[Evidence], str | None]:
    """Select an offered capability without treating it as negotiated state.

    SSH KEXINIT names come from ``algorithm``. Older v1 offers may also have
    populated ``negotiated_group`` without observing a selection.
    """
    allowed = frozenset(evidence_types)

    def select(evidence: Evidence) -> str | None:
        if evidence.evidence_type not in allowed:
            return None
        if evidence.observation_type is ObservationType.OFFERED:
            return evidence.algorithm
        return evidence.negotiated_group or evidence.algorithm

    return select


def select_algorithm_by_evidence_type(*evidence_types: str) -> Callable[[Evidence], str | None]:
    """Select a reported algorithm for the given evidence types."""
    allowed = frozenset(evidence_types)
    return lambda evidence: evidence.algorithm if evidence.evidence_type in allowed else None


def verdict_pairs(
    readiness: str, severity: str, rule_id: str | None = None
) -> list[tuple[str, str]]:
    """Return the ``(name, value)`` pairs for a qureddy verdict block (#315).

    The single home for the ``qureddy:readiness`` / ``qureddy:severity`` / ``qureddy:rule_id``
    property names, so the legacy-cipher emitter (which wraps them as ``Property`` objects) and
    the finding-annotation layer (which wraps them as dicts) cannot disagree on the names.
    ``rule_id`` is omitted when None so callers that carry only readiness/severity get exactly
    those two pairs, in that order.
    """
    pairs = [("qureddy:readiness", readiness), ("qureddy:severity", severity)]
    if rule_id is not None:
        pairs.append(("qureddy:rule_id", rule_id))
    return pairs


POSITIVE_OBSERVATIONS = frozenset(
    {ObservationType.NEGOTIATED, ObservationType.OFFERED, ObservationType.OBSERVED}
)


# Strongest-signal ordering: a group seen negotiated outranks one merely offered or
# observed on a control probe, so the CBOM records the actual handshake outcome (#150).
OBSERVATION_RANK: MappingProxyType[ObservationType, int] = MappingProxyType(
    {
        ObservationType.OBSERVED: 0,
        ObservationType.OFFERED: 1,
        ObservationType.NEGOTIATED: 2,
    }
)


def add_algorithm_assets(
    bom: Bom,
    result: ScanResult,
    provides_edges: dict[str, list[str]],
    *,
    select: Callable[[Evidence], str | None],
    algorithm_properties: Callable[[str], AlgorithmProperties | None],
    extra_properties: Callable[[str], list[Property]] | None = None,
    ref_factory: Callable[[str], str] = algorithm_ref,
) -> dict[str, str]:
    """Emit one ALGORITHM crypto-asset per uniquely named thing ``select`` returns.

    The single collect -> dedup-by-strongest-observation -> emit loop shared by every
    algorithm-asset emitter (TLS groups and cipher suites; SSH KEX / host-key / cipher /
    MAC). ``select`` picks the asset name from one Evidence, or None to skip it;
    ``algorithm_properties`` maps a name to its CycloneDX ``algorithmProperties`` (or
    None). Each component records the strongest observation seen (`qureddy:observation`)
    so a consumer can tell a negotiated asset from one merely offered or seen on a
    control probe (#150). Returns name -> bom-ref for callers that cross-reference the
    assets (e.g. protocol cipher-suite edges).
    """
    strongest: dict[str, Evidence] = {}
    for evidence in result.evidence:
        if evidence.observation_type not in POSITIVE_OBSERVATIONS:
            continue
        name = select(evidence)
        if not name:
            continue
        seen = strongest.get(name)
        if (
            seen is None
            or OBSERVATION_RANK[evidence.observation_type] > OBSERVATION_RANK[seen.observation_type]
        ):
            strongest[name] = evidence
    refs: dict[str, str] = {}
    for name in sorted(strongest):
        ref = ref_factory(name)
        evidence = strongest[name]
        properties = [Property(name="qureddy:observation", value=evidence.observation_type.value)]
        if extra_properties is not None:
            properties.extend(extra_properties(name))
        add_algorithm_component(
            bom,
            name=name,
            ref=ref,
            algorithm_properties=_apply_evidence_metadata(
                name, algorithm_properties(name), evidence
            ),
            provides_edges=provides_edges,
            properties=properties,
        )
        refs[name] = ref
    return refs


def _apply_evidence_metadata(
    name: str, algorithm_properties: AlgorithmProperties | None, evidence: Evidence
) -> AlgorithmProperties | None:
    """Apply canonical values only when evidence names this standalone asset."""
    if algorithm_properties is None:
        return None
    candidate = evidence.algorithm or evidence.negotiated_group
    if candidate is None or candidate.casefold() != name.casefold():
        return algorithm_properties
    if evidence.classical_security_level is not None:
        algorithm_properties.classical_security_level = evidence.classical_security_level
    if evidence.nist_quantum_security_level is not None:
        algorithm_properties.nist_quantum_security_level = evidence.nist_quantum_security_level
    return algorithm_properties


def add_algorithm_component(
    bom: Bom,
    *,
    name: str,
    ref: str,
    algorithm_properties: AlgorithmProperties | None,
    provides_edges: dict[str, list[str]] | None,
    properties: Sequence[Property] = (),
) -> BomRef:
    """Emit an algorithm. Only observed capabilities receive an endpoint provides edge.

    The single place that constructs an algorithm crypto-asset, shared by the evidence-driven
    asset loop above and the certificate-derived single-shot emitters (CA signature algorithm,
    subject public key) so none of them reimplement the component shape (#313). Returns the
    component's BomRef for callers that reference it (e.g. certificateProperties refs).

    Idempotent by bom-ref (#343): if a component with this ref already exists, reuse it rather
    than adding a second. A fully-PQ cert whose signature and subject key are the same
    parameter set (ML-DSA-87 sig + ML-DSA-87 key) resolves both refs to one asset; adding two
    Components with the same bom-ref made cyclonedx rename one to a random ref at
    serialization, orphaning a component and breaking --deterministic.
    """
    existing = next((item for item in bom.components if item.bom_ref.value == ref), None)
    if existing is not None:
        _merge_signature_roles(bom, existing, algorithm_properties, properties)
        return BomRef(value=ref)
    component_properties = [*properties, *_nist_ir_8547_properties(name, algorithm_properties)]
    bom.components.add(
        Component(
            name=name,
            type=ComponentType.CRYPTOGRAPHIC_ASSET,
            bom_ref=ref,
            crypto_properties=CryptoProperties(
                asset_type=CryptoAssetType.ALGORITHM,
                algorithm_properties=algorithm_properties,
                oid=algorithm_oid(name),
            ),
            properties=component_properties,
        )
    )
    if provides_edges is not None:
        add_provides_edge(provides_edges, ref)
    return BomRef(value=ref)


def _merge_signature_roles(
    bom: Bom,
    component: Component,
    incoming: AlgorithmProperties | None,
    properties: Sequence[Property],
) -> None:
    """Keep a subject key's verdict and an issuer signature's functions in either order."""
    crypto = component.crypto_properties
    current = crypto.algorithm_properties if crypto is not None else None
    if (
        current is None
        or incoming is None
        or not (current.primitive == incoming.primitive == CryptoPrimitive.SIGNATURE)
    ):
        return
    names = {prop.name for prop in component.properties}
    additions = [prop for prop in properties if prop.name not in names]
    functions = incoming.crypto_functions - current.crypto_functions
    if not additions and not functions:
        return
    # Both collections affect the component's hash in the BOM's sorted set.
    bom.components.remove(component)
    component.properties.update(additions)
    current.crypto_functions.update(functions)
    bom.components.add(component)


def _nist_ir_8547_properties(
    name: str, algorithm_properties: AlgorithmProperties | None
) -> list[Property]:
    """Project applicable IR 8547 facts as namespaced component properties."""
    if algorithm_properties is None:
        return []
    primitive = (
        algorithm_properties.primitive.value if algorithm_properties.primitive is not None else None
    )
    transition = transition_for_algorithm(
        name, primitive, algorithm_properties.classical_security_level
    )
    if transition is None:
        return []
    return [
        Property(name="qureddy:nist.ir8547.transition", value=transition.schedule),
        Property(name="qureddy:nist.ir8547.family", value=transition.family),
        Property(
            name="qureddy:nist.ir8547.minimum_classical_security",
            value=str(transition.minimum_classical_security_level),
        ),
        Property(name="qureddy:nist.ir8547.source", value=transition.source),
        Property(name="qureddy:nist.ir8547.source_release", value=transition.source_release),
        Property(name="qureddy:nist.ir8547.source_status", value=transition.source_status),
        Property(name="qureddy:nist.ir8547.source_locator", value=transition.source_locator),
        Property(name="qureddy:nist.ir8547.scope", value=transition.scope),
    ]
