# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared QuScore scale and TLS endpoint assessment."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Final, Literal

from pydantic import BaseModel, Field, computed_field

from qureddy.core._quscore_evidence import EligibilityGap, eligibility_gap, leaf_signature
from qureddy.core._quscore_tables import CERT_PATTERNS, CERTIFICATE_POINTS
from qureddy.core._quscore_tables import CIPHER_POINTS as CIPHER_POINTS  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import ScoreCategory as ScoreCategory  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import ScoreFactor as ScoreFactor  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import (
    cipher_factor,
    exchange_factor,
    group_name,
    protocol_weights,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from qureddy.core._quscore_evidence import LeafSignature

QUSCORE_MIN: Final[int] = 300
QUSCORE_MAX: Final[int] = 850
RATING_A_PLUS_MIN: Final[int] = 800
RATING_A_MIN: Final[int] = 750
RATING_B_MIN: Final[int] = 700
RATING_C_MIN: Final[int] = 600
RATING_D_MIN: Final[int] = 450


class QuRating(StrEnum):
    """Letter grade rating (A+ to F)."""

    A_PLUS = "A+"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


def factor_total(factors: Sequence[ScoreFactor]) -> int:
    """Add measured contributions to the shared base before applying scope limits."""
    return QUSCORE_MIN + sum(factor.points for factor in factors)


def bounded_score(raw: int, ceiling: int = QUSCORE_MAX) -> int:
    """Apply both the scope ceiling and the absolute QuScore bounds."""
    return max(QUSCORE_MIN, min(raw, ceiling, QUSCORE_MAX))


class QuScoreResult(BaseModel):
    """Complete QuScore calculation result."""

    method: Literal["quscore-v1"]
    scope: Literal["endpoint"] = Field(
        default="endpoint", exclude_if=lambda value: value == "endpoint"
    )
    pq_kex_points: int = 0
    protocol_points: int = 0
    legacy_penalty: int = 0
    cipher_points: int = 0
    certificate_points: int = 0
    clean_legacy_bonus: int = 0
    factors: list[ScoreFactor] = Field(default_factory=list)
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

    def _eligibility_gap(self) -> str | None:
        """Recover the named zero-point constraint after a JSON round trip."""
        for factor in self.factors:
            if (
                factor.category is ScoreCategory.PROTOCOL
                and factor.points == 0
                and factor.factor in EligibilityGap
            ):
                return factor.factor
        return None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int:
        """Limit top scores to the grade supported by the recorded evidence."""
        ceiling = RATING_A_PLUS_MIN - 1 if self._eligibility_gap() else QUSCORE_MAX
        return bounded_score(self.raw_score, ceiling)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating:
        """Letter rating (A+ to F)."""
        return rating_from_score(self.score)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating_description(self) -> str:
        """Human-readable rating meaning."""
        if reason := self._eligibility_gap():
            return reason
        descriptions = {
            QuRating.A_PLUS: "PQ-ready with ML-KEM and ML-DSA, TLS 1.3 only",
            QuRating.A: "Below the A+ threshold. Review the recorded score factors.",
            QuRating.B: "Strong classical, PQ-capable",
            QuRating.C: "Classical-secure, legacy present",
            QuRating.D: "Weak ciphers or protocols present",
            QuRating.F: "Broken crypto, immediate action required",
        }
        return descriptions[self.rating]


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


def _normalize_cert_algorithm(algo: str) -> str:
    """Normalize certificate signature algorithm name."""
    a = algo.upper().replace("-", "").replace("_", "")
    for pattern, normalized in CERT_PATTERNS:
        if pattern in a:
            return normalized
    if "ECDSA" in a:
        return "ECDSA-384" if "384" in a else "ECDSA-256"
    if "RSA" in a:
        for bits in ("4096", "3072", "2048", "1024"):
            if bits in a:
                return f"RSA-{bits}"
        return "RSA-2048"
    return algo


@dataclass
class _ScoreAccumulator:
    """Mutable state during score calculation."""

    kex: ScoreFactor | None = None
    kex_rank: tuple[int, str, bool, str, str] | None = None
    best_protocol: int = 0
    legacy_penalty: int = 0
    best_cipher: int = 0
    pq_groups: set[str] = field(default_factory=set)
    protocols_neg: list[str] = field(default_factory=list)
    protocols_off: list[str] = field(default_factory=list)
    weak_neg: dict[str, int] = field(default_factory=dict)
    weak_off: dict[str, int] = field(default_factory=dict)
    best_offered_cipher: int = 0
    legacy_seen: set[str] = field(default_factory=set)


def _group_name(row: Mapping[str, object], obs: str) -> str:
    """Only historical factor inputs may omit the negotiated value."""
    group = row.get("negotiated_group")
    if obs == "offered" or "evidence_type" not in row:
        group = group or row.get("expected_group")
    return group_name(group)


def _kex_rank(row: Mapping[str, object], factor: ScoreFactor) -> tuple[int, str, bool, str, str]:
    """Prefer a dedicated group probe to an incidental suite sweep.

    Temporary IDs change during canonicalization. Use measured properties
    before the ID so the same probe remains the source on JSON replay.
    """
    return (
        factor.points,
        factor.factor,
        bool(row.get("expected_group")),
        str(row.get("cipher_suite") or ""),
        factor.source or "",
    )


def _process_kex(row: Mapping[str, object], obs: str, acc: _ScoreAccumulator) -> None:
    """Retain negotiated groups independently of the winning factor."""
    if obs not in {"negotiated", "offered"}:
        return
    group = _group_name(row, obs)
    if obs == "negotiated" and group:
        acc.pq_groups.add(group)
    source = row.get("id")
    candidate = exchange_factor(group, str(source) if source else None, offered=obs == "offered")
    if candidate is None:
        return
    rank = _kex_rank(row, candidate)
    if acc.kex_rank is None or rank > acc.kex_rank:
        acc.kex = candidate
        acc.kex_rank = rank


def _process_protocol(row: Mapping[str, object], obs: str, acc: _ScoreAccumulator) -> None:
    """An offer can set the best version only until a negotiation has been seen."""
    version = str(row.get("protocol_version") or "")
    if not version or obs not in {"negotiated", "offered"}:
        return
    offered = obs == "offered"
    points, penalty = protocol_weights(version, offered=offered)
    versions = acc.protocols_off if offered else acc.protocols_neg
    versions.append(version)
    if not offered or not acc.protocols_neg:
        acc.best_protocol = max(acc.best_protocol, points)
    if penalty and version not in acc.legacy_seen:
        acc.legacy_seen.add(version)
        acc.legacy_penalty += penalty


def _process_cipher(row: Mapping[str, object], obs: str, acc: _ScoreAccumulator) -> None:
    """Keep accepted and negotiated families distinct until all probes are known."""
    suite = str(row.get("cipher_suite") or "")
    if not suite or obs not in {"negotiated", "offered"}:
        return
    offered = obs == "offered"
    candidate = cipher_factor(suite, None, offered=offered)
    if candidate is None:
        return
    if candidate.points < 0:
        penalties = acc.weak_off if offered else acc.weak_neg
        penalties[candidate.factor] = candidate.points
    elif offered:
        acc.best_offered_cipher = max(acc.best_offered_cipher, candidate.points)
    else:
        acc.best_cipher = max(acc.best_cipher, candidate.points)


def _check_tls13_probes(evidence: Sequence[Mapping[str, object]], acc: _ScoreAccumulator) -> None:
    """Check TLS 1.3 from probe results."""
    for e in evidence:
        if e.get("failure_category") or e.get("probe_role") not in (
            "hybrid_readiness",
            "classical_control",
        ):
            continue
        obs = e.get("observation_type", "")
        if obs == "negotiated" and acc.best_protocol < 140:
            acc.best_protocol = 140
            acc.protocols_neg.append("TLSv1.3")
        elif obs == "offered" and not acc.protocols_neg and acc.best_protocol < 140:
            acc.best_protocol = 112
            acc.protocols_off.append("TLSv1.3")


def _build_factors(acc: _ScoreAccumulator) -> list[ScoreFactor]:
    """Build factor list from accumulated scores."""
    factors: list[ScoreFactor] = []
    if acc.kex is not None:
        factors.append(acc.kex)
    if acc.best_protocol > 0:
        proto_name = "TLS 1.3" if acc.best_protocol >= 140 else "TLS 1.2"
        factors.append(
            ScoreFactor(
                category=ScoreCategory.PROTOCOL, factor=proto_name, points=acc.best_protocol
            )
        )
    if acc.legacy_penalty < 0:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.PROTOCOL,
                factor="Legacy protocol penalty",
                points=acc.legacy_penalty,
            )
        )
    if acc.best_cipher > 0:
        factors.append(
            ScoreFactor(category=ScoreCategory.CIPHER, factor="Strong AEAD", points=acc.best_cipher)
        )
    return factors


def _certificate_factor(
    leaf: LeafSignature | None, protocol_observed: bool, factors: list[ScoreFactor]
) -> tuple[str | None, int]:
    """Explain missing certificate evidence independently of handshake outcomes."""
    algorithm = _normalize_cert_algorithm(leaf.algorithm) if leaf else None
    certificate_points = CERTIFICATE_POINTS.get(algorithm, 25) if algorithm else 0
    if leaf or protocol_observed:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.CERTIFICATE,
                factor=algorithm or "Leaf certificate signature unavailable",
                points=certificate_points,
                source=leaf.source if leaf else None,
            )
        )
    return algorithm, certificate_points


def _legacy_bonus(
    cipher_points: int, weak_count: int, evidence: Sequence[Mapping[str, object]]
) -> int:
    """Require a measured cipher before awarding the zero-weakness bonus."""
    if any(
        row.get("evidence_type") == "tls.legacy.protocol"
        and row.get("observation_type") == "not_testable"
        for row in evidence
    ):
        return 0
    if weak_count == 0:
        return 30 if cipher_points else 0
    return 15 if weak_count <= 3 else 0


def _accumulate(evidence: Sequence[Mapping[str, object]]) -> _ScoreAccumulator:
    """Fold successful observations and prefer negotiations over duplicate offers."""
    acc = _ScoreAccumulator()
    for e in evidence:
        if e.get("failure_category"):
            continue
        obs_raw = e.get("observation_type", "")
        obs = obs_raw.value if hasattr(obs_raw, "value") else str(obs_raw)
        _process_kex(e, obs, acc)
        _process_protocol(e, obs, acc)
        _process_cipher(e, obs, acc)
    _check_tls13_probes(evidence, acc)
    acc.best_cipher = acc.best_cipher or acc.best_offered_cipher
    for family in acc.weak_neg:
        acc.weak_off.pop(family, None)
    return acc


def _endpoint_factors(
    acc: _ScoreAccumulator, evidence: Sequence[Mapping[str, object]], leaf: LeafSignature | None
) -> QuScoreResult:
    """Assemble one endpoint score after resolving repeated and offered observations."""
    factors = _build_factors(acc)
    weak_penalty = sum(acc.weak_neg.values()) + sum(acc.weak_off.values())
    all_weak = sorted(acc.weak_neg | acc.weak_off)
    if weak_penalty < 0:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.CIPHER,
                factor=f"{len(all_weak)} weak ciphers",
                points=weak_penalty,
            )
        )
    algorithm, certificate_points = _certificate_factor(leaf, acc.best_protocol > 0, factors)
    clean_bonus = _legacy_bonus(acc.best_cipher, len(all_weak), evidence)
    if clean_bonus > 0:
        label = "Zero weak ciphers" if clean_bonus == 30 else "Few weak ciphers"
        factors.append(
            ScoreFactor(category=ScoreCategory.LEGACY_CLEAN, factor=label, points=clean_bonus)
        )
    return QuScoreResult(
        method="quscore-v1",
        pq_kex_points=acc.kex.points if acc.kex else 0,
        protocol_points=acc.best_protocol,
        legacy_penalty=acc.legacy_penalty + weak_penalty,
        cipher_points=acc.best_cipher,
        certificate_points=certificate_points,
        clean_legacy_bonus=clean_bonus,
        factors=factors,
        pq_groups_accepted=sorted(acc.pq_groups),
        protocols_offered=sorted(set(acc.protocols_neg + acc.protocols_off)),
        weak_ciphers_found=all_weak,
        certificate_algorithm=algorithm,
    )


def calculate_quscore(evidence: Sequence[Mapping[str, object]]) -> QuScoreResult:
    """Apply endpoint eligibility only after calculating all endpoint factors."""
    leaf = leaf_signature(evidence)
    result = _endpoint_factors(_accumulate(evidence), evidence, leaf)
    if result.raw_score >= RATING_A_PLUS_MIN and (gap := eligibility_gap(evidence, leaf)):
        constraint = ScoreFactor(category=ScoreCategory.PROTOCOL, factor=gap, points=0)
        return result.model_copy(update={"factors": [*result.factors, constraint]})
    return result
