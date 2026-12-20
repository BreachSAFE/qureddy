# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Reviewed classical security-strength mappings used by CBOM projections."""

from __future__ import annotations

from types import MappingProxyType

_RSA_OR_FFDH_STRENGTH = MappingProxyType({1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256})
_EC_STRENGTH = MappingProxyType({255: 128, 256: 128, 384: 192, 448: 224, 521: 256})


def classical_security_level_for_family(family: str, bits: int | None) -> int | None:
    """Return NIST SP 800-57 comparable strength for a public-key family."""
    if bits is None:
        return None
    if family in {"RSA", "FFDH"}:
        return _RSA_OR_FFDH_STRENGTH.get(bits)
    if family in {"EC", "Ed25519", "Ed448"}:
        return _EC_STRENGTH.get(bits)
    return None


def classical_security_level_for_kex(name: str, bits: int | None) -> int | None:
    """Return strength for a measured TLS DHE/ECDHE ephemeral group size."""
    if bits is None:
        return None
    lowered = name.casefold()
    if "ecdh" in lowered or "ecdhe" in lowered:
        return _EC_STRENGTH.get(bits)
    if lowered.startswith(("dh", "dhe")) or "diffie-hellman" in lowered:
        return _RSA_OR_FFDH_STRENGTH.get(bits)
    return None


_HASH_COLLISION_BITS = {
    "MD5": 64,
    "SHA": 80,
    "SHA1": 80,
    "SHA224": 112,
    "SHA256": 128,
    "SHA384": 192,
    "SHA512": 256,
    "SM3": 128,
}


def hash_collision_bits(name: str) -> int | None:
    """Return nominal digest collision bits, independent of MACs and PQ categories."""
    return _HASH_COLLISION_BITS.get(name.upper().replace("-", ""))
