# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Score protocol exposure without asserting an authenticated session."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field, computed_field

from .ike import (
    observed_ike,
    recorded_notification,
    weak_ike_transform,
)
from .quscore import (
    QuRating,
    ScoreCategory,
    ScoreFactor,
    bounded_score,
    factor_total,
    rating_from_score,
)
from .rules import rule_band, rule_points, rule_text
from .vocabulary import IkeExchangeMode, IkeProbeState, ObservationType

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .models import Evidence


class ProtocolScore(BaseModel):
    """Bind a protocol observation to its own method and evidence."""

    model_config = {"frozen": True}
    method: Literal["ssh-offers-v1", "ike-exposure-v2"]
    scope: Literal["offered", "ike_exposure"]
    rule_id: str | None = Field(default=None, exclude_if=lambda value: value is None)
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


def _ike_version(row: Evidence) -> str | None:
    """An installed association can establish a version without its opening mode."""
    if row.ike_installed:
        return row.protocol_version if row.evidence_type == "ike.session.installed" else None
    if row.evidence_type != "ike.mode.responded" or not row.ike_exchange_mode:
        return None
    if row.probe_state not in (IkeProbeState.NEGOTIATED, IkeProbeState.OFFERED):
        return None
    expected = "IKEv2" if row.ike_exchange_mode is IkeExchangeMode.IKEV2 else "IKEv1"
    return expected if row.protocol_version == expected else None


def _ike_response(row: Evidence) -> str | None:
    """A notification identifies the attempted exchange, including a rejected IKEv1 probe."""
    if not observed_ike(row):
        return None
    if row.evidence_type == "ike.notify":
        if row.ike_exchange_mode and row.algorithm and row.probe_state is IkeProbeState.FAILED:
            return recorded_notification(row)
        return None
    version = _ike_version(row)
    if version == "IKEv1":
        return "ike.v1.present"
    if version == "IKEv2":
        return "ike.v2.session" if row.ike_session or row.ike_installed else "ike.v2.tool_reported"
    return None


def _ike_attempt(row: Evidence) -> tuple[object, ...]:
    """A transform belongs to one reply from the same peer on the same attempt."""
    return (
        row.asset_id,
        row.source,
        row.protocol,
        row.protocol_version,
        row.ike_exchange_mode,
        row.transport,
        row.attempt_number,
        row.probe_identity,
        row.probe_state,
        row.return_code,
    )


def _ike_sources(evidence: Sequence[Evidence]) -> dict[str, Evidence]:
    """Retain one citation per rule. A transform alone cannot establish a response."""
    sources: dict[str, Evidence] = {}
    replies = set()
    for row in evidence:
        if rule := _ike_response(row):
            sources.setdefault(rule, row)
            if rule in {"ike.v2.session", "ike.v2.tool_reported"}:
                replies.add(_ike_attempt(row))
    for row in evidence:
        if row.failure_category or row.observation_type not in (
            ObservationType.OFFERED,
            ObservationType.NEGOTIATED,
        ):
            continue
        if _ike_attempt(row) in replies and (rule := weak_ike_transform(row)):
            sources.setdefault(rule, row)
    return sources


def _ike_factor(rule: str, row: Evidence) -> str:
    """Keep the observed transform beside its registry contribution."""
    if rule == "ike.dh.weak":
        return rule_text(
            rule, "score_factor", algorithm=row.algorithm or "DH", group=str(row.ike_group_id)
        )
    if rule.startswith("ike.transport."):
        return rule_text(rule, "score_factor", algorithm=row.algorithm or "")
    return rule_text(rule, "score_factor")


def ike_exposure_source(evidence: Sequence[Evidence]) -> tuple[str, Evidence] | None:
    """Select the lowest eligible registry band once across modes, retries and transports."""
    sources = _ike_sources(evidence)
    if not sources:
        return None

    def rank(key: str) -> tuple[int, int]:
        band, priority = rule_band("ike.exposure", key)
        return rule_points("ike.exposure", band), priority

    rule = min(sources, key=rank)
    return rule, sources[rule]


def score_ike_exposure(evidence: Sequence[Evidence]) -> tuple[ProtocolScore | None, str]:
    """Bind the exposure score to the same observation as the recommendation."""
    selected = ike_exposure_source(evidence)
    if selected is None:
        return None, rule_text("ike.exposure", "unavailable")
    rule, row = selected
    band, _ = rule_band("ike.exposure", rule)
    factor = ScoreFactor(
        category=ScoreCategory.PROTOCOL,
        factor=_ike_factor(rule, row),
        points=rule_points("ike.exposure", band),
        source=row.id,
    )
    score = ProtocolScore(
        method="ike-exposure-v2", scope="ike_exposure", rule_id=rule, factors=[factor]
    )
    return score, rule_text("ike.exposure", "reason", outcome=band)
