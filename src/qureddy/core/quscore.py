# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: Apache-2.0
"""QuScore™ 300-850 PQC readiness scoring system.

Approach B: Delegates to existing classifiers in core/pqc.py,
core/signatures.py, and core/ciphers.py. Point tables here are
the single source of truth for scoring weights.
"""

from __future__ import annotations

from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from pydantic import BaseModel, Field, computed_field

if TYPE_CHECKING:
    from collections.abc import Sequence

# ============================================================
# Constants
# ============================================================

QUSCORE_MIN: Final[int] = 300
QUSCORE_MAX: Final[int] = 850
QUSCORE_RANGE: Final[int] = QUSCORE_MAX - QUSCORE_MIN  # 550 points

# Rating thresholds
RATING_A_PLUS_MIN: Final[int] = 800
RATING_A_MIN: Final[int] = 750
RATING_B_MIN: Final[int] = 700
RATING_C_MIN: Final[int] = 600
RATING_D_MIN: Final[int] = 450


class QuRating(StrEnum):
    """Letter grade rating (A+ to F)."""

    A_PLUS = "A+"  # 800-850: PQ-ready, TLS 1.3 only
    A = "A"  # 750-799: Hybrid PQ, minimal legacy
    B = "B"  # 700-749: Strong classical, PQ-capable
    C = "C"  # 600-699: Classical-secure, legacy present
    D = "D"  # 450-599: Weak ciphers or protocols
    F = "F"  # 300-449: Broken crypto


class ScoreCategory(StrEnum):
    """Independent scoring pillars."""

    PQ_KEX = "pq_kex"
    PROTOCOL = "protocol"
    CIPHER = "cipher"
    CERTIFICATE = "certificate"
    LEGACY_CLEAN = "legacy_clean"


# ============================================================
# Point Tables - Single Source of Truth
# ============================================================

# PQ Key Exchange (max +180)
PQ_KEX_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        # PQ KEMs (FIPS 203)
        "ML-KEM-1024": 180,
        "SecP384r1MLKEM1024": 170,
        "X25519MLKEM768": 155,
        "ML-KEM-768": 155,
        "SecP256r1MLKEM768": 150,
        "ML-KEM-512": 120,
        # Classical fallback
        "X25519": 40,
        "secp384r1": 40,
        "secp256r1": 35,
        "ffdhe2048": 25,
        "ffdhe3072": 30,
    }
)

# Protocol (max +140, best offered)
PROTOCOL_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "TLSv1.3": 140,
        "TLSv1.2": 70,
        "TLSv1.1": 30,
        "TLSv1": 0,
        "SSLv3": 0,
    }
)

# Legacy penalties - negotiated is worse than offered
# Negotiated = server actually used weak protocol
# Offered = server accepts weak protocol (downgrade risk)
LEGACY_PENALTIES_NEGOTIATED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "SSLv3": -60,
        "TLSv1": -30,
        "TLSv1.1": -20,
    }
)
LEGACY_PENALTIES_OFFERED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "SSLv3": -40,
        "TLSv1": -15,
        "TLSv1.1": -10,
    }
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
    {
        "DES": -40,
        "3DES": -30,
        "DES-CBC3": -30,
        "RC4": -50,
        "NULL": -60,
        "EXPORT": -60,
        "anon": -50,
    }
)
WEAK_CIPHER_PENALTIES_OFFERED: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        "DES": -20,
        "3DES": -15,
        "DES-CBC3": -15,
        "RC4": -25,
        "NULL": -40,
        "EXPORT": -40,
        "anon": -25,
    }
)

# Certificate signature (max +90)
CERTIFICATE_POINTS: Final[MappingProxyType[str, int]] = MappingProxyType(
    {
        # PQ Signatures (FIPS 204/205)
        "ML-DSA-87": 90,
        "ML-DSA-65": 80,
        "ML-DSA-44": 70,
        "SLH-DSA-SHA2-256s": 85,
        "SLH-DSA-SHA2-256f": 85,
        "SLH-DSA-SHA2-192s": 75,
        "SLH-DSA-SHA2-192f": 75,
        "SLH-DSA-SHA2-128s": 65,
        "SLH-DSA-SHA2-128f": 65,
        # Classical
        "ECDSA-384": 50,
        "ECDSA-256": 40,
        "RSA-4096": 35,
        "RSA-3072": 30,
        "RSA-2048": 25,
        "RSA-1024": 0,
    }
)


# ============================================================
# Score Models
# ============================================================


class ScoreFactor(BaseModel):
    """One contribution to the score."""

    category: ScoreCategory
    factor: str
    points: int
    source: str | None = None

    model_config = {"frozen": True}


class QuScoreResult(BaseModel):
    """Complete QuScore calculation result."""

    # Pillar scores
    pq_kex_points: int = 0
    protocol_points: int = 0
    legacy_penalty: int = 0
    cipher_points: int = 0
    certificate_points: int = 0
    clean_legacy_bonus: int = 0

    # Detailed factors for breakdown display
    factors: list[ScoreFactor] = Field(default_factory=list)

    # Evidence links
    pq_groups_accepted: list[str] = Field(default_factory=list)
    protocols_offered: list[str] = Field(default_factory=list)
    weak_ciphers_found: list[str] = Field(default_factory=list)
    certificate_algorithm: str | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int:
        """Unclamped score."""
        return (
            QUSCORE_MIN
            + self.pq_kex_points
            + self.protocol_points
            + self.legacy_penalty
            + self.cipher_points
            + self.certificate_points
            + self.clean_legacy_bonus
        )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int:
        """Clamped to 300-850."""
        return max(QUSCORE_MIN, min(QUSCORE_MAX, self.raw_score))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating:
        """Letter rating (A+ to F)."""
        return rating_from_score(self.score)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating_description(self) -> str:
        """Human-readable rating meaning."""
        match self.rating:
            case QuRating.A_PLUS:
                return "PQ-ready with ML-KEM and ML-DSA, TLS 1.3 only"
            case QuRating.A:
                return "Hybrid PQ-capable, minimal legacy exposure"
            case QuRating.B:
                return "Strong classical, PQ-capable"
            case QuRating.C:
                return "Classical-secure, legacy present"
            case QuRating.D:
                return "Weak ciphers or protocols present"
            case QuRating.F:
                return "Broken crypto, immediate action required"


def rating_from_score(score: int) -> QuRating:
    """Map numeric score to letter rating."""
    if score >= RATING_A_PLUS_MIN:
        return QuRating.A_PLUS
    if score >= RATING_A_MIN:
        return QuRating.A
    if score >= RATING_B_MIN:
        return QuRating.B
    if score >= RATING_C_MIN:
        return QuRating.C
    if score >= RATING_D_MIN:
        return QuRating.D
    return QuRating.F


# ============================================================
# Score Calculation
# ============================================================


def _normalize_group_name(group: str) -> str:
    """Normalize KEX group name for lookup."""
    # Handle various naming conventions
    g = group.strip()
    gl = g.lower()
    # OpenSSL 3.5 names - check hybrid first (more specific)
    if "x25519mlkem768" in gl or ("x25519" in gl and "mlkem768" in gl):
        return "X25519MLKEM768"
    if "secp384" in gl and "mlkem1024" in gl:
        return "SecP384r1MLKEM1024"
    if "secp256" in gl and "mlkem768" in gl:
        return "SecP256r1MLKEM768"
    # Pure ML-KEM (no hybrid prefix)
    if "mlkem1024" in gl:
        return "ML-KEM-1024"
    if "mlkem768" in gl:
        return "ML-KEM-768"
    if "mlkem512" in gl:
        return "ML-KEM-512"
    # Classical
    if g.lower() in ("x25519", "curve25519"):
        return "X25519"
    if g.lower() in ("secp384r1", "p-384", "prime384v1"):
        return "secp384r1"
    if g.lower() in ("secp256r1", "p-256", "prime256v1"):
        return "secp256r1"
    return g


def _extract_cipher_strength(cipher: str) -> tuple[str | None, str | None]:
    """Extract strength cipher and weak cipher from cipher suite name."""
    c = cipher.upper()
    strong = None
    weak = None

    # Check for strong AEAD
    # TLS 1.3 format: TLS_AES_256_GCM_SHA384
    # TLS 1.2 format: ECDHE-RSA-AES256-GCM-SHA384
    if "AES_256_GCM" in c or "AES256-GCM" in c or "AES-256-GCM" in c:
        strong = "AES-256-GCM"
    elif "CHACHA20" in c:
        strong = "CHACHA20-POLY1305"
    elif "AES_128_GCM" in c or "AES128-GCM" in c or "AES-128-GCM" in c:
        strong = "AES-128-GCM"
    elif "AES256-CCM" in c or "AES-256-CCM" in c:
        strong = "AES-256-CCM"
    elif "AES128-CCM" in c or "AES-128-CCM" in c:
        strong = "AES-128-CCM"
    elif "AES256-CBC" in c or "AES-256-CBC" in c or "AES256-SHA" in c:
        strong = "AES-256-CBC"
    elif "AES128-CBC" in c or "AES-128-CBC" in c or "AES128-SHA" in c:
        strong = "AES-128-CBC"

    # Check for weak
    if "NULL" in c:
        weak = "NULL"
    elif "EXPORT" in c:
        weak = "EXPORT"
    elif "RC4" in c:
        weak = "RC4"
    elif "DES-CBC3" in c or "3DES" in c:
        weak = "3DES"
    elif "DES" in c and "3DES" not in c and "DES-CBC3" not in c:
        weak = "DES"
    elif "anon" in c.lower():
        weak = "anon"

    return strong, weak


def _normalize_cert_algorithm(algo: str) -> str:
    """Normalize certificate signature algorithm name."""
    a = algo.upper().replace("-", "").replace("_", "")
    # ML-DSA
    if "MLDSA87" in a or "DILITHIUM5" in a:
        return "ML-DSA-87"
    if "MLDSA65" in a or "DILITHIUM3" in a:
        return "ML-DSA-65"
    if "MLDSA44" in a or "DILITHIUM2" in a:
        return "ML-DSA-44"
    # ECDSA
    if "ECDSA" in a:
        if "384" in a:
            return "ECDSA-384"
        if "256" in a:
            return "ECDSA-256"
        return "ECDSA-256"  # default
    # RSA
    if "RSA" in a:
        if "4096" in a:
            return "RSA-4096"
        if "3072" in a:
            return "RSA-3072"
        if "2048" in a:
            return "RSA-2048"
        if "1024" in a:
            return "RSA-1024"
        return "RSA-2048"  # default
    return algo


def calculate_quscore(evidence: Sequence[dict[str, Any]]) -> QuScoreResult:
    """Calculate QuScore from QuReddy scan evidence.

    Scoring logic:
    - NEGOTIATED: What modern clients actually get → full points
    - OFFERED: What server accepts → penalties if weak (downgrade risk)

    Evidence is a list of dicts, each with keys like:
    - evidence_type: str
    - observation_type: str (negotiated, offered, rejected, etc.)
    - expected_group: str (for KEX)
    - protocol_version: str
    - cipher_suite: str
    - signature_algorithm: str
    """
    factors: list[ScoreFactor] = []
    pq_groups: list[str] = []
    protocols_negotiated: list[str] = []
    protocols_offered: list[str] = []
    weak_ciphers_negotiated: list[str] = []
    weak_ciphers_offered: list[str] = []
    cert_algo: str | None = None
    legacy_protocols_seen: set[str] = set()  # Dedupe legacy penalty

    best_pq_kex = 0
    best_protocol = 0
    legacy_penalty = 0
    best_cipher = 0
    best_cert = 0

    for e in evidence:
        # observation_type can be string or enum value
        obs_raw = e.get("observation_type", "")
        obs = obs_raw.value if hasattr(obs_raw, "value") else str(obs_raw)
        etype = str(e.get("evidence_type", ""))

        # === PQ KEX (negotiated = full points, offered = partial) ===
        # Check both negotiated_group (from Evidence model) and expected_group (legacy)
        group = str(e.get("negotiated_group", "") or e.get("expected_group", "") or "")
        if group:
            normalized = _normalize_group_name(group)
            pts = PQ_KEX_POINTS.get(normalized, 0)
            if obs == "negotiated":
                # Full points for what we actually got
                if pts > best_pq_kex:
                    best_pq_kex = pts
                    pq_groups.append(normalized)
            elif obs == "offered" and pts > best_pq_kex:
                # 80% credit for offered but not negotiated
                offered_pts = int(pts * 0.8)
                if offered_pts > best_pq_kex:
                    best_pq_kex = offered_pts
                    pq_groups.append(normalized)

        # === Protocol ===
        proto = e.get("protocol_version", "")
        if proto:
            if obs == "negotiated":
                protocols_negotiated.append(proto)
                pts = PROTOCOL_POINTS.get(proto, 0)
                if pts > best_protocol:
                    best_protocol = pts
                # Negotiated weak protocol = worse penalty
                if proto in LEGACY_PENALTIES_NEGOTIATED:
                    if proto not in legacy_protocols_seen:
                        legacy_protocols_seen.add(proto)
                        legacy_penalty += LEGACY_PENALTIES_NEGOTIATED[proto]
            elif obs == "offered":
                protocols_offered.append(proto)
                # Only count offered for best if no negotiated yet
                if not protocols_negotiated:
                    pts = PROTOCOL_POINTS.get(proto, 0)
                    if pts > best_protocol:
                        best_protocol = pts
                # Offered weak protocol = lighter penalty (downgrade risk)
                if proto in LEGACY_PENALTIES_OFFERED:
                    if proto not in legacy_protocols_seen:
                        legacy_protocols_seen.add(proto)
                        legacy_penalty += LEGACY_PENALTIES_OFFERED[proto]

        # === Cipher (negotiated = points, offered weak = penalty) ===
        cipher = str(e.get("cipher_suite", "") or "")
        if cipher:
            strong, weak = _extract_cipher_strength(cipher)
            if obs == "negotiated":
                if strong:
                    pts = CIPHER_POINTS.get(strong, 0)
                    if pts > best_cipher:
                        best_cipher = pts
                # Negotiated weak = worse penalty
                if weak and weak not in weak_ciphers_negotiated:
                    weak_ciphers_negotiated.append(weak)
            elif obs == "offered":
                # Offered strong counts at 80%
                if strong and best_cipher == 0:
                    pts = int(CIPHER_POINTS.get(strong, 0) * 0.8)
                    if pts > best_cipher:
                        best_cipher = pts
                # Offered weak = lighter penalty (downgrade risk)
                if (
                    weak
                    and weak not in weak_ciphers_offered
                    and weak not in weak_ciphers_negotiated
                ):
                    weak_ciphers_offered.append(weak)

        # === Certificate ===
        # Check multiple possible fields for signature algorithm
        sig_algo = (
            e.get("signature_algorithm", "")
            or e.get("handshake_signature", "")
            or e.get("cert_signature", "")
        )
        if sig_algo and not cert_algo:
            cert_algo = _normalize_cert_algorithm(sig_algo)
            best_cert = CERTIFICATE_POINTS.get(cert_algo, 25)  # default RSA-2048

    # Also check for TLS 1.3 from probe results
    for e in evidence:
        if e.get("probe_role") in ("hybrid_readiness", "classical_control"):
            obs = e.get("observation_type", "")
            if obs == "negotiated":
                if best_protocol < 140:
                    best_protocol = 140
                    protocols_negotiated.append("TLSv1.3")
            elif obs == "offered" and not protocols_negotiated:
                if best_protocol < 140:
                    best_protocol = 112  # 80% of 140
                    protocols_offered.append("TLSv1.3")

    # Build factors
    if best_pq_kex > 0:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.PQ_KEX,
                factor=pq_groups[0] if pq_groups else "PQ KEX",
                points=best_pq_kex,
            )
        )

    if best_protocol > 0:
        proto_name = "TLS 1.3" if best_protocol >= 140 else "TLS 1.2"
        factors.append(
            ScoreFactor(
                category=ScoreCategory.PROTOCOL,
                factor=proto_name,
                points=best_protocol,
            )
        )

    if legacy_penalty < 0:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.PROTOCOL,
                factor="Legacy protocol penalty",
                points=legacy_penalty,
            )
        )

    if best_cipher > 0:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.CIPHER,
                factor="Strong AEAD",
                points=best_cipher,
            )
        )

    # Weak cipher penalty - negotiated worse than offered
    weak_penalty = 0
    for wc in weak_ciphers_negotiated:
        weak_penalty += WEAK_CIPHER_PENALTIES_NEGOTIATED.get(wc, -20)
    for wc in weak_ciphers_offered:
        weak_penalty += WEAK_CIPHER_PENALTIES_OFFERED.get(wc, -10)

    all_weak = weak_ciphers_negotiated + weak_ciphers_offered
    if weak_penalty < 0:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.CIPHER,
                factor=f"{len(all_weak)} weak ciphers",
                points=weak_penalty,
            )
        )

    if cert_algo:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.CERTIFICATE,
                factor=cert_algo,
                points=best_cert,
            )
        )

    # Clean legacy bonus
    if len(all_weak) == 0:
        clean_bonus = 30
        factors.append(
            ScoreFactor(
                category=ScoreCategory.LEGACY_CLEAN,
                factor="Zero weak ciphers",
                points=30,
            )
        )
    elif len(all_weak) <= 3:
        clean_bonus = 15
        factors.append(
            ScoreFactor(
                category=ScoreCategory.LEGACY_CLEAN,
                factor="Few weak ciphers",
                points=15,
            )
        )
    else:
        clean_bonus = 0

    return QuScoreResult(
        pq_kex_points=best_pq_kex,
        protocol_points=best_protocol,
        legacy_penalty=legacy_penalty + weak_penalty,
        cipher_points=best_cipher,
        certificate_points=best_cert,
        clean_legacy_bonus=clean_bonus,
        factors=factors,
        pq_groups_accepted=list(set(pq_groups)),
        protocols_offered=list(set(protocols_negotiated + protocols_offered)),
        weak_ciphers_found=all_weak,
        certificate_algorithm=cert_algo,
    )


# ============================================================
# CLI for testing
# ============================================================

if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) > 1:
        with open(sys.argv[1]) as f:
            data = json.load(f)
        evidence = data.get("evidence", [])
        result = calculate_quscore(evidence)
        print(f"QuScore: {result.score} ({result.rating.value})")
        print(f"Rating: {result.rating_description}")
        print()
        print("Breakdown:")
        for factor in result.factors:
            sign = "+" if factor.points > 0 else ""
            print(f"  {factor.category.value}: {factor.factor} {sign}{factor.points}")
        print()
        print(f"PQ Groups: {result.pq_groups_accepted}")
        print(f"Protocols: {result.protocols_offered}")
        print(f"Weak Ciphers: {result.weak_ciphers_found}")
    else:
        # Demo with synthetic data
        demo_evidence = [
            {"expected_group": "X25519MLKEM768", "observation_type": "negotiated"},
            {"protocol_version": "TLSv1.3", "observation_type": "offered"},
            {"protocol_version": "TLSv1.2", "observation_type": "offered"},
            {"cipher_suite": "TLS_AES_256_GCM_SHA384", "observation_type": "offered"},
            {"signature_algorithm": "ECDSA-256"},
        ]
        result = calculate_quscore(demo_evidence)
        print(f"Demo QuScore: {result.score} ({result.rating.value})")
        print(f"Raw: {result.raw_score}")
        for factor in result.factors:
            print(f"  {factor.category}: {factor.factor} {factor.points:+d}")
