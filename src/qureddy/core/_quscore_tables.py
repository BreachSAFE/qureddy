# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""QuScore point tables - single source of truth for scoring weights.

    Point tables -> raw score -> evidence eligibility check -> grade

One probe supplies transport points. Leaf credit and exposure cite separate evidence.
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

# TLS protocol weights.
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

# TLS cipher weights.
PREFERRED_TLS13: Final = "tls.cipher-suite.1302"
SCORED_TLS13: Final = frozenset({"tls.cipher-suite.1301", PREFERRED_TLS13, "tls.cipher-suite.1303"})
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

# Each confirmed endpoint exposure category contributes once.
TLS_DEPRECATED_PENALTY: Final[int] = -20
TLS_WEAK_PENALTY: Final[int] = -35
TLS_KEX_PENALTY: Final[int] = -25
TLS_FALLBACK_PENALTY: Final[int] = -30

# Path weights also serve email transport and rank alternate TLS paths.
WEAK_CIPHER_PENALTIES_NEGOTIATED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"DES": -40, "3DES": -30, "DES-CBC3": -30, "RC4": -50, "NULL": -60, "EXPORT": -60, "anon": -50}
)
WEAK_CIPHER_PENALTIES_OFFERED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {"DES": -20, "3DES": -15, "DES-CBC3": -15, "RC4": -25, "NULL": -40, "EXPORT": -40, "anon": -25}
)

# TLS certificate issuer signature weights.
# CNSA 2.0: ML-DSA-87 only (or LMS/XMSS for firmware). Lower ML-DSA variants not approved.
CERTIFICATE_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        # CNSA 2.0 approved
        "ML-DSA-87": 90,
        # PQ but not CNSA approved
        **{
            f"SLH-DSA-{hash_name}-{bits}{variant}": weight
            for hash_name in ("SHA2", "SHAKE")
            for bits, weight in ((128, 45), (192, 60), (256, 75))
            for variant in ("S", "F")
        },
        "ML-DSA-65": 65,
        "ML-DSA-44": 50,
        # Only a verified issuing key can establish a modulus or curve size.
        "ECDSA-384": 40,
        "ECDSA-256": 35,
        "RSA-4096": 30,
        "RSA-3072": 25,
        "RSA-2048": 20,
        "RSA-1024": 0,
        "EDDSA": 25,
    }
)


def compact_label(value: object) -> str:
    """Compare complete algorithm labels while allowing delimiter variations."""
    return str(value).strip().upper().replace("-", "").replace("_", "")


GROUP_EXACT: Final[MappingProxyType[str, str]] = MappingProxyType(
    {
        **{compact_label(group): group for group in PQ_KEX_POINTS},
        "CURVE25519": "X25519",
        "P384": "secp384r1",
        "PRIME384V1": "secp384r1",
        "P256": "secp256r1",
        "PRIME256V1": "secp256r1",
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
