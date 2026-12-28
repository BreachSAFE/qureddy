# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Classified SSH offers and linked findings -> one inventory grade."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal, NamedTuple

from pydantic import BaseModel, computed_field

from .quscore import (
    QuRating,
    ScoreCategory,
    ScoreFactor,
    bounded_score,
    factor_total,
    rating_from_score,
)
from .ssh_algorithms import classify_kex
from .vocabulary import ObservationType, Readiness

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .models import Evidence, Finding


class SSHScore(BaseModel):
    """Score advertised algorithms without asserting a negotiated session."""

    model_config = {"frozen": True}
    method: Literal["ssh-offers-v1"]
    scope: Literal["offered"] = "offered"
    factors: list[ScoreFactor]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int:
        """Add each factor once to the shared base."""
        return factor_total(self.factors)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int:
        """Stay within the QuScore range."""
        return bounded_score(self.raw_score)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating:
        """Use the shared letter bands."""
        return rating_from_score(self.score)


class _Offer(NamedTuple):
    """Sort by credit and break ties by algorithm name."""

    points: int
    name: str
    source: str


def _is_hybrid_kex(kind: str, algorithm: str) -> bool:
    """Recognize registered hybrids without assigning them a NIST category."""
    profile = classify_kex(algorithm) if kind == "ssh.kex" else None
    return profile is not None and profile.is_hybrid


def _credit(kind: str, *, level: int | None, hybrid: bool) -> int | None:
    """Use PQ credit only for asymmetric roles."""
    match kind:
        case "ssh.kex":
            return 125 if level or hybrid else 50
        case "ssh.hostkey":
            return 150 if level else 75
        case "ssh.cipher":
            return 100
        case "ssh.mac":
            return 50
        case _:
            return None


def _classified_offer(row: Evidence, weak: set[str]) -> tuple[str, _Offer] | None:
    """Accept only observed SSH offers with a classification or a linked weakness.

    Issue #1516: include PQ hybrid KEX even when ``nist_quantum_security_level``
    is None (e.g. sntrup761x25519 predates NIST categories but is still PQ).
    """
    if row.protocol != "ssh" or row.observation_type is not ObservationType.OFFERED:
        return None
    if row.failure_category is not None or not row.algorithm:
        return None
    level = row.nist_quantum_security_level
    kind = row.evidence_type.removesuffix(".weak")
    hybrid = _is_hybrid_kex(kind, row.algorithm)
    if level is None and row.id not in weak and not hybrid:
        return None
    points = _credit(kind, level=level, hybrid=hybrid)
    if points is None:
        return None
    return kind, _Offer(0 if row.id in weak else points, row.algorithm, row.id)


def _weak_references(findings: Sequence[Finding]) -> set[str]:
    """Bind weak offers to the findings that identified them."""
    return {
        ref
        for finding in findings
        if finding.readiness is Readiness.CLASSICALLY_WEAK
        for ref in finding.evidence_ids
    }


def _offers(
    evidence: Sequence[Evidence], findings: Sequence[Finding]
) -> dict[str, dict[str, _Offer]]:
    """Collapse duplicates, retaining the weak finding's evidence reference."""
    weak = _weak_references(findings)
    groups: dict[str, dict[str, _Offer]] = {}
    assets: set[str] = set()
    classified_exchange = False
    for row in evidence:
        candidate = _classified_offer(row, weak)
        if candidate is None:
            continue
        kind, offer = candidate
        # SNTRUP can earn hybrid credit alongside a classified offer. A failed or
        # inferred observation cannot supply that baseline (#1516, #1548).
        if row.evidence_type == "ssh.kex" and row.nist_quantum_security_level is not None:
            classified_exchange = True
        assets.add(row.asset_id)
        group = groups.setdefault(kind, {})
        previous = group.get(offer.name)
        if previous is None or offer.points < previous.points:
            group[offer.name] = offer
    return groups if len(assets) == 1 and classified_exchange else {}


def score_ssh_offers(evidence: Sequence[Evidence], findings: Sequence[Finding]) -> SSHScore | None:
    """Grade the strongest and weakest exchanges and the floor of each other role."""
    groups = _offers(evidence, findings)
    if not groups.get("ssh.kex") or not groups.get("ssh.hostkey"):
        return None
    exchanges = groups["ssh.kex"].values()
    factors = [
        _factor(ScoreCategory.PQ_KEX, "Best exchange", max(exchanges)),
        _factor(ScoreCategory.PQ_KEX, "Exchange floor", min(exchanges)),
        _factor(ScoreCategory.HOST_KEY, "Host key", min(groups["ssh.hostkey"].values())),
        _factor(
            ScoreCategory.CIPHER, "Cipher", min(groups.get("ssh.cipher", {}).values(), default=None)
        ),
        _factor(ScoreCategory.MAC, "MAC", min(groups.get("ssh.mac", {}).values(), default=None)),
    ]
    return SSHScore(method="ssh-offers-v1", factors=factors)


def _factor(category: ScoreCategory, role: str, offer: _Offer | None) -> ScoreFactor:
    """Cite each contribution or explain why the role earned no points."""
    if offer is None:
        return ScoreFactor(category=category, factor=f"{role} · no classified offer", points=0)
    return ScoreFactor(
        category=category, factor=f"{role} · {offer.name}", points=offer.points, source=offer.source
    )
