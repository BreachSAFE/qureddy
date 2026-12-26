# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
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

    model_config = ConfigDict(frozen=True, extra="forbid")

    negotiated: int | None = Field(default=None, ge=0, le=5)
    best_offered: int | None = Field(default=None, ge=0, le=5)
    floor: int | None = Field(default=None, ge=0, le=5)


KEX_EVIDENCE_TYPES = frozenset(
    {
        "tls.negotiation",
        "ssh.kex",
        "ssh.kex.weak",
        "ike.dh_group",
    }
)
_POSITIVE_OBSERVATIONS = frozenset(
    {ObservationType.NEGOTIATED, ObservationType.OFFERED, ObservationType.OBSERVED}
)


def _is_positive_kex(item: Evidence) -> bool:
    """Exclude failed probes and non-exchange categories before aggregation."""
    return (
        # A saved SMTP hop has inventory but establishes no endpoint offer range.
        item.email is None
        and item.evidence_type in KEX_EVIDENCE_TYPES
        and item.observation_type in _POSITIVE_OBSERVATIONS
        and item.failure_category is None
    )


def _is_primary(item: Evidence) -> bool:
    """Alternative probes cannot stand in for the primary handshake."""
    return (
        item.probe_role is ProbeRole.HYBRID_READINESS
        and item.observation_type is ObservationType.NEGOTIATED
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
    classified = [
        (item, item.nist_quantum_security_level)
        for item in evidence
        if _is_positive_kex(item) and item.nist_quantum_security_level is not None
    ]
    if not classified:
        return None
    levels = [level for _, level in classified]
    primary = [level for item, level in classified if _is_primary(item)]
    return NistLevels(
        negotiated=primary[0] if primary else None,
        best_offered=max(levels),
        floor=min(levels),
    )
