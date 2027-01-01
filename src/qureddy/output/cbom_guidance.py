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
from qureddy.core.crypto_catalog.builtin import (
    IKEV2_KE,
    SSH_KEX,
    TLS_GROUP_NAME,
    builtin_catalog,
    ssh_transport_component,
)
from qureddy.core.ike import ikev2_named_transform, ikev2_transform_field, ikev2_transform_oid
from qureddy.core.vocabulary import ObservationType
from qureddy.output.cbom_assets import POSITIVE_OBSERVATIONS, algorithm_ref
from qureddy.output.cbom_components import certificate_signature_ref

if TYPE_CHECKING:
    from datetime import date, datetime

    from cyclonedx.model.bom import Bom
    from cyclonedx.model.component import Component

    from qureddy.core.crypto_catalog import AlgorithmSpec
    from qureddy.core.crypto_catalog.evaluation import UsageDecision
    from qureddy.core.crypto_catalog.guidance import NistStatus
    from qureddy.core.models import Evidence, ScanResult


type _IkeTransforms = dict[str, tuple[tuple[str, AlgorithmSpec], ...]]


def _identities(
    component: Component, ike_transforms: _IkeTransforms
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
    if name in ike_transforms:
        return ike_transforms[name]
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


def _ike_parts(row: Evidence) -> tuple[tuple[str, AlgorithmSpec], ...] | None:
    """Resolve groups by numeric identity and named transforms by their namespace."""
    field = ikev2_transform_field(row)
    if field is None:
        return None
    if field in {"ke", "addke"}:
        if row.ike_group_id is None:
            return None
        return builtin_catalog().resolve_components(Protocol.IKE, IKEV2_KE, str(row.ike_group_id))
    part = ikev2_named_transform(row)
    return (part,) if part else None


def _ike_transforms(result: ScanResult) -> _IkeTransforms:
    """Index positive IKEv2 observations by exact namespace and wire identity."""
    transforms: _IkeTransforms = {}
    for row in result.evidence:
        if not row.algorithm or (parts := _ike_parts(row)) is None:
            continue
        # Conflicting observations for one display name remain ambiguous.
        if transforms.setdefault(row.algorithm, parts) != parts:
            transforms[row.algorithm] = ()
    return transforms


def _signer_sizes(result: ScanResult) -> dict[str, int]:
    sizes = {}
    for row in result.evidence:
        cert = row.certificate
        if row.observation_type is ObservationType.OBSERVED and cert and cert.verified_signer_bits:
            sizes[certificate_signature_ref(cert)] = cert.verified_signer_bits
    return sizes


def _attach(bom: Bom, component: Component, properties: list[Property], oid: str | None) -> None:
    """Reindex the component because the library hashes its properties."""
    bom.components.remove(component)
    if oid and component.crypto_properties and not component.crypto_properties.oid:
        component.crypto_properties.oid = oid
    component.properties.update(properties)
    bom.components.add(component)


def _guidance_date(completed_at: datetime) -> date:
    """Anchor guidance to the scan date without applying the rendering host's time zone."""
    return completed_at.astimezone(UTC).date() if completed_at.tzinfo else completed_at.date()


def add_usage_guidance(bom: Bom, result: ScanResult) -> None:
    """Keep hypothetical uses separate from observed endpoint operations."""
    as_of = _guidance_date(result.scan.completed_at)
    ike_transforms = _ike_transforms(result)
    ssh_transports = {
        (algorithm_ref(row.algorithm), row.algorithm): part
        for row in result.evidence
        if row.protocol == "ssh"
        and row.observation_type in POSITIVE_OBSERVATIONS
        and row.algorithm
        and (part := ssh_transport_component(row.evidence_type, row.algorithm))
    }
    signer_sizes = _signer_sizes(result)
    for component in tuple(bom.components):
        ref = component.bom_ref.value or ""
        bits = signer_sizes.get(ref)
        # CBOM references fold case, while SSH names are case-sensitive.
        transport = ssh_transports.get((ref, component.name))
        if transport is None:
            parts = _identities(component, ike_transforms)
            oid = (
                ikev2_transform_oid(parts[0])
                if component.name in ike_transforms and len(parts) == 1
                else None
            )
        else:
            parts, oid = (transport,), transport[1].oid
        properties = [
            prop
            for role, algorithm in parts
            if (prop := _guidance(role, algorithm, as_of, bits)) is not None
        ]
        if properties or oid:
            _attach(bom, component, properties, oid)
