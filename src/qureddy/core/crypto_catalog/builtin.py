# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Packaged crypto-registry.json → immutable snapshot → IKE identities."""

from __future__ import annotations

import hashlib
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog.compiler import compile_catalog
from qureddy.core.crypto_catalog.models import CatalogDefinition, CryptoPrimitive, Protocol

if TYPE_CHECKING:
    from qureddy.core.crypto_catalog.models import AlgorithmSpec
    from qureddy.core.crypto_catalog.snapshot import CryptoCatalogSnapshot

IKEV2_KE = "iana-ikev2.ke"


@cache
def builtin_catalog() -> CryptoCatalogSnapshot:
    """Compile the shipped snapshot once, binding its receipt to the exact bytes."""
    raw = resources.files("qureddy.data").joinpath("crypto-registry.json").read_bytes()
    return compile_catalog(
        CatalogDefinition.model_validate_json(raw),
        content_sha256=hashlib.sha256(raw).hexdigest(),
    )


def ike_ml_kem(version: str | None, group_id: int | None) -> AlgorithmSpec | None:
    """An IKEv1 group number cannot establish an IKEv2 ML-KEM identity."""
    if version != "IKEv2" or group_id is None:
        return None
    catalog = builtin_catalog()
    match = catalog.classify(Protocol.IKE, IKEV2_KE, str(group_id))
    if len(match.algorithm_ids) != 1:
        return None
    algorithm = catalog.algorithms_by_id[match.algorithm_ids[0]]
    if algorithm.facts.primitive is CryptoPrimitive.KEM and algorithm.id.startswith("ml-kem-"):
        return algorithm
    return None
