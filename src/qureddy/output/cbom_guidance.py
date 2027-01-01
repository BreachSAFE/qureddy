# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Attach cited per-operation guidance to observed algorithms at scan completion."""

from __future__ import annotations

import json
from datetime import UTC
from typing import TYPE_CHECKING

from cyclonedx.model import Property
from cyclonedx.model.crypto import CryptoAssetType

from qureddy.core.crypto_catalog import Protocol
from qureddy.core.crypto_catalog.builtin import builtin_catalog

if TYPE_CHECKING:
    from datetime import date, datetime

    from cyclonedx.model.bom import Bom
    from cyclonedx.model.component import Component

    from qureddy.core.crypto_catalog import AlgorithmSpec
    from qureddy.core.crypto_catalog.evaluation import UsageDecision


def _identities(component: Component) -> tuple[tuple[str, AlgorithmSpec], ...]:
    """Prefer an exact scheme over a generic OID that omits its curve or hash."""
    catalog = builtin_catalog()
    crypto = component.crypto_properties
    if crypto is None or crypto.asset_type != CryptoAssetType.ALGORITHM:
        return ()
    name = component.name
    for protocol, namespace, value in (
        (Protocol.TLS, "iana-tls.signature-name", name),
        (Protocol.SSH, "iana-ssh.host-key", name),
        (Protocol.CERTIFICATE, "x509.name", name),
        (Protocol.CERTIFICATE, "x509.oid", crypto.oid),
    ):
        if value and (parts := catalog.resolve_components(protocol, namespace, value)):
            return parts
    algorithm = catalog.resolve_algorithm("standard-name", name)
    if algorithm is None and crypto.oid:
        algorithm = catalog.resolve_algorithm("oid", crypto.oid)
    return (("algorithm", algorithm),) if algorithm else ()


def _usage(decision: UsageDecision) -> dict[str, object]:
    """Retain the citation keys and any evidence still required by the rule."""
    result: dict[str, object] = {"resolution": decision.resolution}
    if decision.phase:
        result.update(decision.phase.model_dump(mode="json", by_alias=True, exclude_none=True))
    if decision.missing:
        result["missing"] = decision.missing
    if decision.conditions:
        result["conditions"] = decision.conditions
    result["sources"] = sorted({s.source for rule in decision.rules for s in rule.sources})
    return result


def _guidance(role: str, algorithm: AlgorithmSpec, as_of: date) -> Property | None:
    catalog = builtin_catalog()
    record = catalog.nist_for(algorithm)
    ref = algorithm.nist_ref
    if record is None or ref is None:
        return None
    uses = sorted({use for i in ref.status_indices for use in record.status[i].uses})
    data: dict[str, object] = {
        "as_of": as_of.isoformat(),
        "algorithm_id": algorithm.id,
        "record_id": ref.record_id,
        "role": role,
        "by_use": {use: _usage(catalog.evaluate(algorithm, use, as_of=as_of)) for use in uses},
    }
    if condition := algorithm.facts.rbg_condition:
        data["rbg_condition"] = condition.model_dump()
    return Property(name="breachsafe:nist.guidance", value=json.dumps(data, separators=(",", ":")))


def add_usage_guidance(bom: Bom, *, completed_at: datetime) -> None:
    """Keep hypothetical uses separate from observed endpoint operations."""
    as_of = completed_at.astimezone(UTC).date() if completed_at.tzinfo else completed_at.date()
    for component in tuple(bom.components):
        properties = [
            prop
            for role, algorithm in _identities(component)
            if (prop := _guidance(role, algorithm, as_of)) is not None
        ]
        if properties:
            # Component hashes include the properties in the library's sorted set.
            bom.components.remove(component)
            component.properties.update(properties)
            bom.components.add(component)
