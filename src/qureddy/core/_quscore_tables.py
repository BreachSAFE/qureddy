# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: Apache-2.0
"""QuScore point tables - single source of truth for scoring weights."""

from __future__ import annotations

from types import MappingProxyType
from typing import Final

# PQ Key Exchange (max +180)
PQ_KEX_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "ML-KEM-1024": 180,
        "SecP384r1MLKEM1024": 170,
        "X25519MLKEM768": 155,
        "ML-KEM-768": 155,
        "SecP256r1MLKEM768": 150,
        "ML-KEM-512": 120,
        "X25519": 40,
        "secp384r1": 40,
        "secp256r1": 35,
        "ffdhe2048": 25,
        "ffdhe3072": 30,
    }
)

# Protocol (max +140, best offered)
PROTOCOL_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"TLSv1.3": 140, "TLSv1.2": 70, "TLSv1.1": 30, "TLSv1": 0, "SSLv3": 0}
)

# Legacy penalties - negotiated is worse than offered
LEGACY_PENALTIES_NEGOTIATED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"SSLv3": -60, "TLSv1": -30, "TLSv1.1": -20}
)
LEGACY_PENALTIES_OFFERED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"SSLv3": -40, "TLSv1": -15, "TLSv1.1": -10}
)

# Cipher strength (max +110, best available)
CIPHER_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "AES-256-GCM": 110,
        "CHACHA20-POLY1305": 110,
        "AES-128-GCM": 90,
        "AES-256-CCM": 85,
        "AES-128-CCM": 75,
        "AES-256-CBC": 60,
        "AES-128-CBC": 50,
    }
)

# Weak cipher penalties - negotiated is worse than offered
WEAK_CIPHER_PENALTIES_NEGOTIATED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"DES": -40, "3DES": -30, "DES-CBC3": -30, "RC4": -50, "NULL": -60, "EXPORT": -60, "anon": -50}
)
WEAK_CIPHER_PENALTIES_OFFERED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"DES": -20, "3DES": -15, "DES-CBC3": -15, "RC4": -25, "NULL": -40, "EXPORT": -40, "anon": -25}
)

# Certificate signature (max +90)
CERTIFICATE_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "ML-DSA-87": 90,
        "ML-DSA-65": 80,
        "ML-DSA-44": 70,
        "SLH-DSA-SHA2-256s": 85,
        "SLH-DSA-SHA2-256f": 85,
        "SLH-DSA-SHA2-192s": 75,
        "SLH-DSA-SHA2-192f": 75,
        "SLH-DSA-SHA2-128s": 65,
        "SLH-DSA-SHA2-128f": 65,
        "ECDSA-384": 50,
        "ECDSA-256": 40,
        "RSA-4096": 35,
        "RSA-3072": 30,
        "RSA-2048": 25,
        "RSA-1024": 0,
    }
)

# Normalization tables - reduce cyclomatic complexity
GROUP_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    ("x25519mlkem768", "X25519MLKEM768"),
    ("secp384r1mlkem1024", "SecP384r1MLKEM1024"),
    ("secp256r1mlkem768", "SecP256r1MLKEM768"),
    ("mlkem1024", "ML-KEM-1024"),
    ("mlkem768", "ML-KEM-768"),
    ("mlkem512", "ML-KEM-512"),
)

GROUP_EXACT: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        "x25519": "X25519",
        "curve25519": "X25519",
        "secp384r1": "secp384r1",
        "p-384": "secp384r1",
        "prime384v1": "secp384r1",
        "secp256r1": "secp256r1",
        "p-256": "secp256r1",
        "prime256v1": "secp256r1",
    }
)

CIPHER_STRONG_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    ("AES_256_GCM", "AES-256-GCM"),
    ("AES256-GCM", "AES-256-GCM"),
    ("AES-256-GCM", "AES-256-GCM"),
    ("CHACHA20", "CHACHA20-POLY1305"),
    ("AES_128_GCM", "AES-128-GCM"),
    ("AES128-GCM", "AES-128-GCM"),
    ("AES-128-GCM", "AES-128-GCM"),
    ("AES256-CCM", "AES-256-CCM"),
    ("AES-256-CCM", "AES-256-CCM"),
    ("AES128-CCM", "AES-128-CCM"),
    ("AES-128-CCM", "AES-128-CCM"),
    ("AES256-CBC", "AES-256-CBC"),
    ("AES-256-CBC", "AES-256-CBC"),
    ("AES256-SHA", "AES-256-CBC"),
    ("AES128-CBC", "AES-128-CBC"),
    ("AES-128-CBC", "AES-128-CBC"),
    ("AES128-SHA", "AES-128-CBC"),
)

CIPHER_WEAK_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    ("NULL", "NULL"),
    ("EXPORT", "EXPORT"),
    ("RC4", "RC4"),
    ("DES-CBC3", "3DES"),
    ("3DES", "3DES"),
)

CERT_PATTERNS: Final[tuple[tuple[str, str], ...]] = (
    ("MLDSA87", "ML-DSA-87"),
    ("DILITHIUM5", "ML-DSA-87"),
    ("MLDSA65", "ML-DSA-65"),
    ("DILITHIUM3", "ML-DSA-65"),
    ("MLDSA44", "ML-DSA-44"),
    ("DILITHIUM2", "ML-DSA-44"),
)
