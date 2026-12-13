# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Adapt shared symmetric-cipher classification to CycloneDX (#315).

The domain vocabulary lives in ``qureddy.core.ciphers``. This module preserves the
CycloneDX enum adapter used by TLS, legacy TLS, and SSH emitters.
"""

from __future__ import annotations

from cyclonedx.model.crypto import AlgorithmProperties, CryptoFunction, CryptoPrimitive

from qureddy.core.ciphers import cipher_classical_bits
from qureddy.core.ciphers import cipher_primitive as classify_cipher_primitive

__all__ = [
    "cipher_algorithm_properties",
    "cipher_classical_bits",
    "cipher_primitive",
    "mac_algorithm_properties",
]

_PRIMITIVE_FUNCTIONS = {
    CryptoPrimitive.AE: (CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT),
    CryptoPrimitive.BLOCK_CIPHER: (CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT),
    CryptoPrimitive.STREAM_CIPHER: (CryptoFunction.ENCRYPT, CryptoFunction.DECRYPT),
    CryptoPrimitive.HASH: (CryptoFunction.DIGEST,),
    CryptoPrimitive.MAC: (CryptoFunction.TAG,),
    CryptoPrimitive.OTHER: (CryptoFunction.UNKNOWN,),
    CryptoPrimitive.UNKNOWN: (CryptoFunction.UNKNOWN,),
}


def _crypto_functions(primitive: CryptoPrimitive) -> list[CryptoFunction]:
    return list(_PRIMITIVE_FUNCTIONS.get(primitive, (CryptoFunction.UNKNOWN,)))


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
        nist_quantum_security_level=0,
    )


def mac_algorithm_properties(_name: str) -> AlgorithmProperties:
    """Build the shared CycloneDX projection for a keyed hash."""
    return AlgorithmProperties(
        primitive=CryptoPrimitive.MAC,
        crypto_functions=_crypto_functions(CryptoPrimitive.MAC),
        nist_quantum_security_level=0,
    )
