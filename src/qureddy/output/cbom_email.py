# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Project individual signature uses while sharing algorithm and key material assets."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from cyclonedx.model import Property

from qureddy.core.email import DKIMSignature, PostmasterReport
from qureddy.core.email_policy import DeliveryContext
from qureddy.output.cbom_assets import add_algorithm_component, algorithm_ref
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.cbom_findings import _stable_evidence_keys
from qureddy.output.cbom_public_key import add_public_key_material

if TYPE_CHECKING:
    from cyclonedx.model.bom import Bom

    from qureddy.core.models import ScanResult


def add_email_components(
    bom: Bom, result: ScanResult, provides_edges: dict[str, list[str]]
) -> None:
    """Keep per-signature data under its evidence key, never on a shared algorithm."""
    if result.target.scheme != "email":
        return
    refs = _stable_evidence_keys(result)
    strengths: dict[str, set[int | None]] = defaultdict(set)
    keys: dict[str, DKIMSignature] = {}
    for item in result.evidence:
        prefix = f"qureddy:email.{refs[item.id]}"
        bom.metadata.properties.add(Property(name=f"{prefix}.id", value=item.id))
        data = item.email
        if isinstance(data, DeliveryContext):
            # Keep receiver claims distinct from crypto components and omit contact addresses.
            context = data.model_dump_json(exclude={"contacts"}, exclude_none=True)
            bom.metadata.properties.add(Property(name=f"{prefix}.context", value=context))
        if isinstance(data, PostmasterReport):
            bom.metadata.properties.add(
                Property(name="qureddy:email.postmaster", value=data.model_dump_json())
            )
        if isinstance(data, DKIMSignature):
            strengths[data.signature_algorithm].add(item.classical_security_level)
            bom.metadata.properties.add(Property(name=f"{prefix}.source", value=item.source))
            bom.metadata.properties.add(
                Property(name=f"{prefix}.dkim", value=data.model_dump_json(exclude_none=True))
            )
            if data.public_key:
                keys.setdefault(data.public_key.spki_sha256, data)
    _add_methods(bom, strengths, provides_edges)
    for sig in keys.values():
        _add_key(bom, sig, provides_edges)


def _add_methods(
    bom: Bom, strengths: dict[str, set[int | None]], provides_edges: dict[str, list[str]]
) -> None:
    """One component per declared method, even when a message has multiple signers."""
    for name, levels in strengths.items():
        # Mixed key sizes cannot supply one strength for the whole algorithm.
        level = next(iter(levels)) if len(levels) == 1 else None
        add_algorithm_component(
            bom,
            name=name,
            ref=algorithm_ref(name),
            provides_edges=provides_edges,
            algorithm_properties=signature_algorithm_properties(name, level),
        )


def _add_key(bom: Bom, sig: DKIMSignature, provides_edges: dict[str, list[str]]) -> None:
    """A historical receipt cannot establish current key lifecycle state."""
    key = sig.public_key
    if key is None:
        return
    add_public_key_material(
        bom,
        ref=f"crypto/key/dkim-{key.spki_sha256}",
        name=f"{key.algorithm}-{key.bits} DKIM {key.owner}",
        algorithm_ref=algorithm_ref(sig.signature_algorithm),
        provides_edges=provides_edges,
        size=key.bits,
        state=None,
    )
