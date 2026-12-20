# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Evidence-scoped NIST quantum-security category rollups."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field

from qureddy.core.vocabulary import ObservationType, ProbeRole

if TYPE_CHECKING:
    from qureddy.core.models import Evidence


class NistLevels(BaseModel):
    """Three distinct NIST category views of accepted key-exchange evidence."""

    model_config = ConfigDict(frozen=True)

    negotiated: int | None = Field(default=None, ge=0, le=5)
    best_offered: int | None = Field(default=None, ge=0, le=5)
    floor: int | None = Field(default=None, ge=0, le=5)


_KEX_EVIDENCE_TYPES = frozenset(
    {
        "tls.negotiation",
        "tls.probe.parse",
        "ssh.kex",
        "ssh.kex.weak",
        "ike.dh_group",
    }
)
_POSITIVE_OBSERVATIONS = frozenset(
    {ObservationType.NEGOTIATED, ObservationType.OFFERED, ObservationType.OBSERVED}
)


def nist_levels(evidence: Sequence[Evidence]) -> NistLevels | None:
    """Roll up classified KEX evidence without mixing observation meanings.

    ``negotiated`` comes only from the primary TLS hybrid-readiness result.
    Classical controls stay in ``floor`` because they are downgrade-path
    probes. SSH KEXINIT offers contribute capability and floor values while
    remaining outside ``negotiated``.

    ``best_offered`` and ``floor`` include every successful classified KEX
    observation, including negotiated, offered, and observed records. A level
    of zero remains a known classical category. An empty or unclassified KEX
    set returns ``None`` so unknown remains distinct from zero.
    """
    accepted = tuple(
        item for item in (_accepted_kex(item) for item in evidence) if item is not None
    )
    levels = tuple(item.nist_quantum_security_level for item in accepted)
    classified_levels = tuple(level for level in levels if level is not None)
    if not classified_levels:
        return None
    return NistLevels(
        negotiated=_negotiated_level(accepted),
        best_offered=max(classified_levels),
        floor=min(classified_levels),
    )


def _accepted_kex(evidence: Evidence) -> Evidence | None:
    """Keep one positive, classified key-exchange observation for aggregation."""
    if evidence.evidence_type not in _KEX_EVIDENCE_TYPES:
        return None
    if evidence.observation_type not in _POSITIVE_OBSERVATIONS:
        return None
    if evidence.failure_category is not None:
        return None
    return evidence


def _negotiated_level(evidence: Sequence[Evidence]) -> int | None:
    """Return the primary confirmed negotiated KEX category."""
    primary = tuple(
        item.nist_quantum_security_level
        for item in evidence
        if item.probe_role is ProbeRole.HYBRID_READINESS
        and item.observation_type is ObservationType.NEGOTIATED
        and item.nist_quantum_security_level is not None
    )
    return max(primary) if primary else None
