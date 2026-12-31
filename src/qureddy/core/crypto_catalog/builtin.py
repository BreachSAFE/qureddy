# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Packaged crypto-registry.json → immutable snapshot → protocol lookups."""

from __future__ import annotations

import hashlib
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog.compiler import compile_catalog
from qureddy.core.crypto_catalog.models import CatalogDefinition, ComponentRole, Protocol

if TYPE_CHECKING:
    from qureddy.core.crypto_catalog.snapshot import CryptoCatalogSnapshot

IKEV2_KE = "iana-ikev2.ke"
SSH_KEX = "iana-ssh.kex"
TLS_GROUP_NAME = "iana-tls.group-name"


@cache
def builtin_catalog() -> CryptoCatalogSnapshot:
    """Compile the shipped snapshot once, binding its receipt to the exact bytes."""
    raw = resources.files("qureddy.data").joinpath("crypto-registry.json").read_bytes()
    return compile_catalog(
        CatalogDefinition.model_validate_json(raw),
        content_sha256=hashlib.sha256(raw).hexdigest(),
    )


def dnssec_name(number: int, namespace: str) -> str | None:
    """Return the registered mnemonic or the inventory spelling for this DNSSEC number."""
    entry = builtin_catalog().resolve_entry(Protocol.DNSSEC, "iana-dnssec.algorithm", str(number))
    if entry is None:
        return None
    return next((id_.value for id_ in entry.identifiers if id_.namespace == namespace), None)


def digest_name(protocol: Protocol, namespace: str, number: int) -> str | None:
    """Resolve an assigned digest in its protocol namespace."""
    parts = builtin_catalog().resolve_components(protocol, namespace, str(number))
    return next((a.name for role, a in parts if role is ComponentRole.DIGEST), None)
