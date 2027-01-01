# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Adapt shared symmetric-cipher classification to CycloneDX (#315).

The domain vocabulary lives in ``qureddy.core.ciphers``. This module preserves the
CycloneDX enum adapter used by TLS, legacy TLS, and SSH emitters.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cyclonedx.model.crypto import AlgorithmProperties, CryptoFunction, CryptoPrimitive

from qureddy.core.ciphers import cipher_classical_bits, transport_nist_level
from qureddy.core.ciphers import cipher_primitive as classify_cipher_primitive
from qureddy.core.crypto_catalog.builtin import tls13_suite
from qureddy.core.crypto_strength import hash_collision_bits
from qureddy.core.tls_cipher_suites import cipher_suite_identity

if TYPE_CHECKING:
    from qureddy.core.models import Evidence

__all__ = [
    "cipher_algorithm_properties",
    "cipher_classical_bits",
    "cipher_primitive",
    "decompose_cipher_suite",
    "hash_algorithm_properties",
    "mac_algorithm_properties",
    "select_suite_role",
]

_PRIMITIVE_FUNCTIONS = {
    CryptoPrimitive.AE: (CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT),
    CryptoPrimitive.BLOCK_CIPHER: (CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT),
    CryptoPrimitive.STREAM_CIPHER: (CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT),
    CryptoPrimitive.HASH: (CryptoFunction.DIGEST,),
    CryptoPrimitive.MAC: (CryptoFunction.TAG,),
}


def _crypto_functions(primitive: CryptoPrimitive) -> list[CryptoFunction]:
    return list(_PRIMITIVE_FUNCTIONS.get(primitive, ()))


def cipher_primitive(name: str) -> CryptoPrimitive:
    """CycloneDX primitive for a symmetric cipher name (all classical today)."""
    return CryptoPrimitive(classify_cipher_primitive(name))


def cipher_algorithm_properties(name: str) -> AlgorithmProperties:
    """Build the shared CycloneDX projection for a symmetric cipher."""
    primitive = cipher_primitive(name)
    return AlgorithmProperties(
        primitive=primitive,
        classical_security_level=cipher_classical_bits(name),
        crypto_functions=_crypto_functions(primitive),
        nist_quantum_security_level=transport_nist_level(name, "cipher"),
    )


def hash_algorithm_properties(name: str) -> AlgorithmProperties:
    """Build a hash asset with collision-strength metadata.

    Hashes do not receive a NIST PQC category: that scale is not a hash
    classification.  The classical value is the reviewed collision-strength
    projection used by the wallet lane and is intentionally absent for an
    unknown digest rather than guessed (#806/#952).
    """
    bits = hash_collision_bits(name)
    return AlgorithmProperties(
        primitive=CryptoPrimitive.HASH,
        classical_security_level=bits,
        crypto_functions=[CryptoFunction.DIGEST],
    )


@dataclass(frozen=True, slots=True)
class CipherSuiteParts:
    """The independently classified algorithms packed into one TLS suite."""

    key_exchange: str | None
    authentication: str | None
    cipher: str
    digest: str | None

    def for_role(self, role: str) -> str | None:
        """Return the component name for one suite role."""
        return {
            "key_exchange": self.key_exchange,
            "authentication": self.authentication,
            "cipher": self.cipher,
            "digest": self.digest,
        }[role]


_DIGEST_SUFFIX = re.compile(r"_(SHA(?:1|224|256|384|512)?|MD5|SM3)$", re.IGNORECASE)


def _digest_name(token: str) -> str:
    normalized = token.upper()
    if normalized == "SHA":
        return "SHA-1"
    if normalized.startswith("SHA") and normalized != "SHAKE":
        return f"SHA-{normalized.removeprefix('SHA')}"
    return normalized


def _cipher_name(token: str) -> str:
    normalized = token.replace("_", "-").upper()
    if normalized.startswith("3DES-"):
        return normalized
    return normalized


def _key_exchange_and_auth(token: str) -> tuple[str | None, str | None]:
    parts = token.split("_")
    key_exchange: str | None = next(
        (candidate for candidate in ("ECDHE", "ECDH", "DHE", "DH", "SRP") if candidate in parts),
        None,
    )
    authentication: str | None = next(
        (candidate for candidate in ("ECDSA", "RSA", "DSS", "DSA") if candidate in parts),
        None,
    )
    if key_exchange is None and "RSA" in parts and parts == ["RSA"]:
        # TLS_RSA suites use RSA key transport and RSA authentication. Keep
        # those roles distinct so one component is not misclassified as both
        # PKE and signature when it is deduplicated (#806).
        key_exchange = "RSA-PKE"
    if key_exchange is None and "PSK" in parts:
        key_exchange = "PSK"
    return key_exchange, authentication


def decompose_cipher_suite(name: str) -> CipherSuiteParts | None:
    """Split a registered TLS suite into separately inventoryable algorithms.

    The parser accepts the canonical IANA name and the aliases already covered
    by ``cipher_suite_identity``.  Unknown packed names return ``None`` so the
    CBOM retains them losslessly as an opaque observed asset instead of
    inventing constituents (#806).
    """
    if suite := tls13_suite(name):
        return CipherSuiteParts(
            key_exchange=None,
            authentication=None,
            cipher=suite.aead.name,
            digest=suite.digest.name,
        )
    canonical, _identifiers = cipher_suite_identity(name)
    if not _identifiers:
        return None
    body = canonical.removeprefix("TLS_")
    if "_WITH_" in body:
        key_auth, cipher_digest = body.split("_WITH_", 1)
    else:
        key_auth, cipher_digest = "", body
    digest_match = _DIGEST_SUFFIX.search(cipher_digest)
    digest = _digest_name(digest_match.group(1)) if digest_match else None
    cipher_token = cipher_digest[: digest_match.start()] if digest_match else cipher_digest
    if not cipher_token:
        return None
    key_exchange, authentication = _key_exchange_and_auth(key_auth)
    if "_WITH_" in body and key_exchange is None:
        return None
    return CipherSuiteParts(
        key_exchange=key_exchange,
        authentication=authentication,
        cipher=_cipher_name(cipher_token),
        digest=digest,
    )


def select_suite_role(
    suite_name: Callable[[Evidence], str | None], role: str | None
) -> Callable[[Evidence], str | None]:
    """Select one constituent, reserving the final role-less pass for opaque suites."""

    def select(evidence: Evidence) -> str | None:
        name = suite_name(evidence)
        if name is None:
            return None
        parts = decompose_cipher_suite(name)
        if role is None:
            return name if parts is None else None
        return parts.for_role(role) if parts is not None else None

    return select


def mac_algorithm_properties(name: str) -> AlgorithmProperties:
    """Build the shared CycloneDX projection for a keyed hash."""
    functions = () if name.casefold() in {"none", "hmac-none"} else (CryptoFunction.TAG,)
    return AlgorithmProperties(
        primitive=CryptoPrimitive.MAC,
        crypto_functions=list(functions),
        nist_quantum_security_level=transport_nist_level(name, "mac"),
    )
