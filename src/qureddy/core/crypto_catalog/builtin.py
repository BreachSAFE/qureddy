# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""BreachSAFE registry → immutable snapshot → protocol lookups."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING

from qureddy.core.crypto_catalog.compiler import REGISTRY_FILENAME, compile_published
from qureddy.core.crypto_catalog.models import ComponentRole, CryptoPrimitive, EntryKind, Protocol

if TYPE_CHECKING:
    from qureddy.core.crypto_catalog.models import AlgorithmSpec
    from qureddy.core.crypto_catalog.snapshot import CryptoCatalogSnapshot

IKEV2_KE = "iana-ikev2.ke"
SSH_KEX = "iana-ssh.kex"
TLS_GROUP_NAME = "iana-tls.group-name"


@cache
def builtin_catalog() -> CryptoCatalogSnapshot:
    """Compile the shipped snapshot once, binding its receipt to the exact bytes."""
    raw = resources.files("qureddy.data").joinpath(REGISTRY_FILENAME).read_bytes()
    return compile_published(raw)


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


def ssh_transport_component(
    evidence_type: str, name: str
) -> tuple[ComponentRole, AlgorithmSpec] | None:
    """Resolve an offered primitive in the namespace of its SSH name-list."""
    if evidence_type == "ssh.cipher":
        namespace = "iana-ssh.cipher"
    elif evidence_type == "ssh.mac":
        namespace = "iana-ssh.mac"
        # The OpenSSH suffix specifies packet ordering. The base name identifies the MAC.
        name = name.removesuffix("-etm@openssh.com")
    else:
        return None
    parts = builtin_catalog().resolve_components(Protocol.SSH, namespace, name)
    return parts[0] if len(parts) == 1 else None


_TLS_SUITE_NAME = "iana-tls.cipher-suite-name"
_TLS_SUITE_CODE = "iana-tls.cipher-suite"
_TLS13_ROLES = frozenset({ComponentRole.CONFIDENTIALITY, ComponentRole.DIGEST})


@dataclass(frozen=True, slots=True)
class Tls13Suite:
    """Registry identity and the two independently referenced TLS 1.3 algorithms."""

    id: str
    codepoint: str
    aead: AlgorithmSpec
    digest: AlgorithmSpec


def tls13_suite(name: str | None) -> Tls13Suite | None:
    """Resolve an RFC 9846 suite through the packaged snapshot."""
    if not name:
        return None
    catalog = builtin_catalog()
    entry = catalog.resolve_entry(Protocol.TLS, _TLS_SUITE_NAME, name)
    if entry is None:
        return None
    codes = [i.value for i in entry.identifiers if i.namespace == _TLS_SUITE_CODE]
    parts = dict(catalog.resolve_components(Protocol.TLS, _TLS_SUITE_NAME, name))
    if entry.kind is not EntryKind.CIPHER_SUITE or len(codes) != 1:
        raise ValueError(f"Invalid TLS suite binding: {entry.id}")
    if len(entry.algorithms) != len(_TLS13_ROLES) or parts.keys() != _TLS13_ROLES:
        raise ValueError(f"Invalid TLS 1.3 roles: {entry.id}")
    if parts[ComponentRole.CONFIDENTIALITY].facts.primitive is not CryptoPrimitive.AE:
        raise ValueError(f"Invalid TLS 1.3 AEAD: {entry.id}")
    return Tls13Suite(
        id=entry.id,
        codepoint=codes[0],
        aead=parts[ComponentRole.CONFIDENTIALITY],
        digest=parts[ComponentRole.DIGEST],
    )
