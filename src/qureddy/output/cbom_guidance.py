# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Attach cited per-operation guidance to observed algorithms at scan completion."""

from __future__ import annotations

import json
from datetime import UTC
from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.crypto import CryptoAssetType, CryptoPrimitive

from qureddy.core.crypto_catalog import Protocol
from qureddy.core.crypto_catalog.builtin import IKEV2_KE, SSH_KEX, TLS_GROUP_NAME, builtin_catalog
from qureddy.core.vocabulary import ObservationType
from qureddy.output.cbom_components import certificate_signature_ref

if TYPE_CHECKING:
    from datetime import date

    from cyclonedx.model.bom import Bom
    from cyclonedx.model.component import Component

    from qureddy.core.crypto_catalog import AlgorithmSpec
    from qureddy.core.crypto_catalog.evaluation import UsageDecision
    from qureddy.core.crypto_catalog.guidance import NistStatus
    from qureddy.core.models import ScanResult


def _ike_identity(groups: set[int]) -> tuple[tuple[str, AlgorithmSpec], ...]:
    """A reused display name with conflicting groups is ambiguous."""
    if len(groups) != 1:
        return ()
    return builtin_catalog().resolve_components(Protocol.IKE, IKEV2_KE, str(next(iter(groups))))


def _identities(
    component: Component, ike_groups: dict[str, set[int]]
) -> tuple[tuple[str, AlgorithmSpec], ...]:
    """Prefer an exact scheme over a generic OID that omits its curve or hash."""
    crypto = component.crypto_properties
    if crypto is None or crypto.asset_type != CryptoAssetType.ALGORITHM:
        return ()
    if (
        crypto.algorithm_properties
        and crypto.algorithm_properties.primitive is CryptoPrimitive.COMBINER
    ):
        return ()  # Each constituent has its own component and usage rules.
    name = component.name
    if groups := ike_groups.get(name):
        return _ike_identity(groups)
    return _named_identities(name, crypto.oid)


def _named_identities(name: str, oid: str | None) -> tuple[tuple[str, AlgorithmSpec], ...]:
    """Use a full scheme ahead of a generic family OID."""
    catalog = builtin_catalog()
    for protocol, namespace, value in (
        (Protocol.TLS, TLS_GROUP_NAME, name),
        (Protocol.SSH, SSH_KEX, name),
        (Protocol.TLS, "iana-tls.signature-name", name),
        (Protocol.SSH, "iana-ssh.host-key", name),
        (Protocol.CERTIFICATE, "x509.name", name),
        (Protocol.CERTIFICATE, "x509.oid", oid),
    ):
        if value and (parts := catalog.resolve_components(protocol, namespace, value)):
            if namespace in (TLS_GROUP_NAME, SSH_KEX) and len(parts) > 1:
                return ()
            return parts
    return _algorithm_identity(name, oid)


def _algorithm_identity(name: str, oid: str | None) -> tuple[tuple[str, AlgorithmSpec], ...]:
    catalog = builtin_catalog()
    for namespace, value in (("standard-name", name), ("ike.ecp-name", name), ("oid", oid)):
        if value and (algorithm := catalog.resolve_algorithm(namespace, value)):
            return (("algorithm", algorithm),)
    return ()


def _sources(decision: UsageDecision) -> list[str]:
    return sorted({s.source for rule in decision.rules for s in rule.sources})


def _usage(decision: UsageDecision) -> dict[str, object]:
    """Retain the citation keys and any evidence still required by the rule."""
    result: dict[str, object] = {"resolution": decision.resolution}
    if decision.phase:
        result.update(decision.phase.model_dump(mode="json", by_alias=True, exclude_none=True))
    if decision.missing:
        result["missing"] = decision.missing
    if decision.conditions:
        result["conditions"] = decision.conditions
    result["sources"] = _sources(decision)
    return result


def _curve_oid(algorithm: AlgorithmSpec) -> str | None:
    if not algorithm.facts.curve:
        return None
    curve = builtin_catalog().resolve_algorithm("standard-name", algorithm.facts.curve)
    return curve.oid if curve else None


def _decisions(
    algorithm: AlgorithmSpec, rules: list[NistStatus], signer_bits: int | None, as_of: date
) -> dict[str, object]:
    """Supply a verified signer size only for operations constrained by the modulus."""
    catalog = builtin_catalog()
    by_use: dict[str, dict[str, object]] = {}
    data: dict[str, object] = {"by_use": by_use}
    for use in sorted({use for rule in rules for use in rule.uses}):
        parameters: dict[str, str | int] = {}
        if signer_bits and _requires_modulus(catalog.guidance_for(algorithm, use)):
            parameters["modulus_bits"] = signer_bits
            data["parameters"] = parameters
        by_use[use] = _usage(catalog.evaluate(algorithm, use, as_of=as_of, parameters=parameters))
    return data


def _requires_modulus(rules: tuple[NistStatus, ...]) -> bool:
    return any(rule.parameters and rule.parameters.modulus_bits for rule in rules)


def _guidance(
    role: str, algorithm: AlgorithmSpec, as_of: date, signer_bits: int | None
) -> Property | None:
    catalog = builtin_catalog()
    record = catalog.nist_for(algorithm)
    ref = algorithm.nist_ref
    if record is None or ref is None:
        return None
    rules = [record.status[i] for i in ref.status_indices]
    data: dict[str, object] = {
        "as_of": as_of.isoformat(),
        "algorithm_id": algorithm.id,
        "record_id": ref.record_id,
        "role": role,
        "rules": [
            rule.model_dump(mode="json", by_alias=True, exclude_unset=True) for rule in rules
        ],
        **_decisions(algorithm, rules, signer_bits, as_of),
    }
    if curve_oid := _curve_oid(algorithm):
        data["curve_oid"] = curve_oid
    if condition := algorithm.facts.rbg_condition:
        data["rbg_condition"] = condition.model_dump()
    return Property(name="breachsafe:nist.guidance", value=json.dumps(data, separators=(",", ":")))


def _ike_groups(result: ScanResult) -> dict[str, set[int]]:
    """Resolve IANA numbers even when a tool uses its own spelling."""
    groups: dict[str, set[int]] = {}
    for row in result.evidence:
        if (row.protocol, row.protocol_version) != ("ike", "IKEv2"):
            continue
        if row.evidence_type not in {"ike.dh_group", "ike.addke.selected"}:
            continue
        if row.algorithm and row.ike_group_id is not None:
            groups.setdefault(row.algorithm, set()).add(row.ike_group_id)
    return groups


def _signer_sizes(result: ScanResult) -> dict[str, int]:
    sizes = {}
    for row in result.evidence:
        cert = row.certificate
        if row.observation_type is ObservationType.OBSERVED and cert and cert.verified_signer_bits:
            sizes[certificate_signature_ref(cert)] = cert.verified_signer_bits
    return sizes


def _attach(bom: Bom, component: Component, properties: list[Property]) -> None:
    """Reindex the component because the library hashes its properties."""
    bom.components.remove(component)
    component.properties.update(properties)
    bom.components.add(component)


def add_usage_guidance(bom: Bom, result: ScanResult) -> None:
    """Keep hypothetical uses separate from observed endpoint operations."""
    completed_at = result.scan.completed_at
    as_of = completed_at.astimezone(UTC).date() if completed_at.tzinfo else completed_at.date()
    ike_groups = _ike_groups(result)
    signer_sizes = _signer_sizes(result)
    for component in tuple(bom.components):
        bits = signer_sizes.get(component.bom_ref.value or "")
        properties = [
            prop
            for role, algorithm in _identities(component, ike_groups)
            if (prop := _guidance(role, algorithm, as_of, bits)) is not None
        ]
        if properties:
            _attach(bom, component, properties)
