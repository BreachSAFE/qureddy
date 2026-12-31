# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Packaged crypto-registry.json → immutable snapshot → protocol lookups."""

from __future__ import annotations

import hashlib
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog.compiler import compile_catalog
from qureddy.core.crypto_catalog.models import CatalogDefinition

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
