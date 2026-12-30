# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Score protocol exposure without asserting an authenticated session."""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, computed_field

from .quscore import (
    QuRating,
    ScoreCategory,
    ScoreFactor,
    bounded_score,
    factor_total,
    rating_from_score,
)
from .vocabulary import IkeExchangeMode, IkeProbeState, ObservationType

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .models import Evidence


class ProtocolScore(BaseModel):
    """Bind a protocol observation to its own method and evidence."""

    model_config = {"frozen": True}
    method: Literal["ssh-offers-v1", "ike-exposure-v1"]
    scope: Literal["offered", "ikev1"]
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


def _confirmed_ikev1(row: Evidence) -> bool:
    """An established association proves IKEv1 even when its opening mode is absent."""
    if row.protocol != "ike" or row.protocol_version != "IKEv1":
        return False
    if row.failure_category or row.observation_type is not ObservationType.OBSERVED:
        return False
    if row.ike_installed:
        return row.evidence_type == "ike.session.installed"
    return (
        row.evidence_type == "ike.mode.responded"
        and row.ike_exchange_mode in (IkeExchangeMode.IKEV1_MAIN, IkeExchangeMode.IKEV1_AGGRESSIVE)
        and row.probe_state in (IkeProbeState.NEGOTIATED, IkeProbeState.OFFERED)
    )


def score_ike_exposure(evidence: Sequence[Evidence]) -> tuple[ProtocolScore | None, str]:
    """RFC 9395 §3 deprecates IKEv1. A confirmed response earns no credit above the base."""
    for row in evidence:
        if _confirmed_ikev1(row):
            factor = ScoreFactor(
                category=ScoreCategory.PROTOCOL,
                factor="Protocol · IKEv1 deprecated (RFC 9395 §3)",
                points=0,
                source=row.id,
            )
            return (
                ProtocolScore(method="ike-exposure-v1", scope="ikev1", factors=[factor]),
                "The recorded IKEv1 session sets the exposure score to the minimum."
                if row.ike_session or row.ike_installed
                else "IKEv1 support sets the score to the minimum. Tunnel authentication was not assessed.",
            )
    if any(row.ike_session or row.ike_installed for row in evidence):
        return None, "The IKEv1 exposure score applies only to confirmed IKEv1 sessions."
    return None, "IKE observations do not establish an authenticated tunnel grade."
