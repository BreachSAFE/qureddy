# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: Apache-2.0
"""QuScore point tables - single source of truth for scoring weights.

    Point tables -> raw score -> evidence eligibility check -> grade

QuScore reserves A+ (800-850) for the following observations:
  - ML-KEM-1024 for key establishment
  - ML-DSA-87 for the session signature, leaf key and issuer signature
  - AES-256-GCM for symmetric encryption
  - TLS 1.3 only

Weights alone can exceed 799 without a qualifying negotiation.
The eligibility check in _quscore_evidence caps those scores at 799.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Final

# PQ Key Exchange (max +180)
# CNSA 2.0: ML-KEM-1024 only. Category 5 = 180, Category 3 = 130, Category 1 = 90
PQ_KEX_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        # CNSA 2.0 approved (Category 5)
        "ML-KEM-1024": 180,
        "SecP384r1MLKEM1024": 175,  # hybrid with approved KEM
        # PQ-capable but not CNSA approved (Category 3)
        "ML-KEM-768": 130,
        "X25519MLKEM768": 125,
        "SecP256r1MLKEM768": 120,
        # PQ-capable but not CNSA approved (Category 1)
        "ML-KEM-512": 90,
        # Classical only - no PQ protection
        "X25519": 40,
        "secp384r1": 40,
        "secp256r1": 35,
        "ffdhe3072": 30,
        "ffdhe2048": 25,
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
# CNSA 2.0: AES-256 only. ChaCha20 is strong but not CNSA-approved.
CIPHER_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        # CNSA 2.0 approved
        "AES-256-GCM": 110,
        "AES-256-CCM": 100,
        "AES-256-CBC": 70,
        # Strong but not CNSA approved
        "CHACHA20-POLY1305": 95,
        "AES-128-GCM": 75,
        "AES-128-CCM": 65,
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
# CNSA 2.0: ML-DSA-87 only (or LMS/XMSS for firmware). Lower ML-DSA variants not approved.
CERTIFICATE_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        # CNSA 2.0 approved
        "ML-DSA-87": 90,
        "LMS": 90,  # stateful hash-based, CNSA approved for firmware
        "XMSS": 90,  # stateful hash-based, CNSA approved for firmware
        # PQ but not CNSA approved
        "SLH-DSA-SHA2-256s": 75,
        "SLH-DSA-SHA2-256f": 75,
        "ML-DSA-65": 65,
        "SLH-DSA-SHA2-192s": 60,
        "SLH-DSA-SHA2-192f": 60,
        "ML-DSA-44": 50,
        "SLH-DSA-SHA2-128s": 45,
        "SLH-DSA-SHA2-128f": 45,
        # Classical - deprecated by 2035
        "ECDSA-384": 40,
        "ECDSA-256": 35,
        "RSA-4096": 30,
        "RSA-3072": 25,
        "RSA-2048": 20,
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
