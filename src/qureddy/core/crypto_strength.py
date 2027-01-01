# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Reviewed classical security-strength mappings used by CBOM projections."""

from __future__ import annotations

from functools import cache
from types import MappingProxyType

from qureddy.core.crypto_catalog.builtin import builtin_catalog

_RSA_OR_FFDH_STRENGTH = MappingProxyType({1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256})


@cache
def _ec_strengths() -> MappingProxyType[int, int]:
    """Compare only the measured sizes already recognized by certificate and TLS evidence."""
    sizes = {"curve25519": 255, "curve448": 448, "P-256": 256, "P-384": 384, "P-521": 521}
    return MappingProxyType(
        {
            sizes[a.facts.curve]: a.facts.classical_security_level
            for a in builtin_catalog().algorithms_by_id.values()
            if a.facts.curve in sizes and a.facts.classical_security_level is not None
        }
    )


def classical_security_level_for_family(family: str, bits: int | None) -> int | None:
    """Return NIST SP 800-57 comparable strength for a public-key family."""
    if bits is None:
        return None
    if family in {"RSA", "FFDH"}:
        return _RSA_OR_FFDH_STRENGTH.get(bits)
    if family in {"EC", "Ed25519", "Ed448"}:
        return _ec_strengths().get(bits)
    return None


def classical_security_level_for_kex(name: str, bits: int | None) -> int | None:
    """Return strength for a measured TLS DHE/ECDHE ephemeral group size."""
    if bits is None:
        return None
    lowered = name.casefold()
    if "ecdh" in lowered or "ecdhe" in lowered:
        return _ec_strengths().get(bits)
    if lowered.startswith(("dh", "dhe")) or "diffie-hellman" in lowered:
        return _RSA_OR_FFDH_STRENGTH.get(bits)
    return None


_HASH_COLLISION_BITS = {
    "BIP340TAGGEDHASH": 128,
    "KECCAK256": 128,
    "MD5": 64,
    "RIPEMD160": 80,
    "SHA": 80,
    "SHA1": 80,
    "SHA224": 112,
    "SHA256": 128,
    "SHA256D": 128,
    "SHA384": 192,
    "SHA512": 256,
    "SM3": 128,
}


def hash_collision_bits(name: str) -> int | None:
    """Return nominal digest collision bits, independent of MACs and PQ categories."""
    return _HASH_COLLISION_BITS.get(name.upper().replace("-", ""))
