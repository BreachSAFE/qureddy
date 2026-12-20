# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Focused tests for the protocol-neutral NIST category rollup."""

from __future__ import annotations

import pytest

from qureddy.core.models import Evidence, FailureCategory, ObservationType, ProbeRole
from qureddy.core.nist_levels import NistLevels, nist_levels
from qureddy.scanners.common.rollup import scan_nist_quantum_security_levels


def _evidence(
    identifier: str,
    *,
    level: int | None,
    observation: ObservationType,
    evidence_type: str = "tls.negotiation",
    role: ProbeRole | None = None,
    failure: FailureCategory | None = None,
) -> Evidence:
    return Evidence(
        id=identifier,
        asset_id="asset-1",
        evidence_type=evidence_type,
        observation_type=observation,
        source="tests.test_nist_levels",
        nist_quantum_security_level=level,
        probe_role=role,
        failure_category=failure,
    )


def test_primary_negotiated_best_offered_and_floor_are_separate() -> None:
    levels = nist_levels(
        [
            _evidence(
                "primary",
                level=3,
                observation=ObservationType.NEGOTIATED,
                role=ProbeRole.HYBRID_READINESS,
            ),
            _evidence(
                "coverage",
                level=5,
                observation=ObservationType.OFFERED,
                role=ProbeRole.HYBRID_COVERAGE,
            ),
            _evidence(
                "control",
                level=0,
                observation=ObservationType.NEGOTIATED,
                role=ProbeRole.CLASSICAL_CONTROL,
            ),
            _evidence(
                "certificate",
                level=5,
                observation=ObservationType.OBSERVED,
                evidence_type="tls.cert.signature",
            ),
            _evidence(
                "cipher",
                level=1,
                observation=ObservationType.OBSERVED,
                evidence_type="tls.ciphersuite",
            ),
        ]
    )

    assert levels == NistLevels(negotiated=3, best_offered=5, floor=0)


def test_missing_primary_keeps_negotiated_unknown_with_level_five_coverage() -> None:
    levels = nist_levels(
        [
            _evidence(
                "alternative",
                level=5,
                observation=ObservationType.NEGOTIATED,
                role=ProbeRole.HYBRID_COVERAGE,
            ),
            _evidence(
                "control",
                level=0,
                observation=ObservationType.NEGOTIATED,
                role=ProbeRole.CLASSICAL_CONTROL,
            ),
        ]
    )

    assert levels == NistLevels(negotiated=None, best_offered=5, floor=0)


def test_observed_capability_has_unknown_negotiated_level() -> None:
    levels = nist_levels(
        [
            _evidence(
                "observed",
                level=3,
                observation=ObservationType.OBSERVED,
                role=ProbeRole.HYBRID_COVERAGE,
            )
        ]
    )

    assert levels == NistLevels(negotiated=None, best_offered=3, floor=3)


def test_ssh_offers_contribute_capability_and_floor_without_negotiation() -> None:
    levels = nist_levels(
        [
            _evidence(
                "ssh-hybrid",
                level=3,
                observation=ObservationType.OFFERED,
                evidence_type="ssh.kex",
            ),
            _evidence(
                "ssh-classical",
                level=0,
                observation=ObservationType.OFFERED,
                evidence_type="ssh.kex",
            ),
        ]
    )

    assert levels == NistLevels(negotiated=None, best_offered=3, floor=0)


@pytest.mark.parametrize(
    "records",
    [
        [],
        [
            _evidence(
                "declined",
                level=5,
                observation=ObservationType.NOT_OFFERED,
                role=ProbeRole.HYBRID_COVERAGE,
            )
        ],
        [
            _evidence(
                "failed",
                level=5,
                observation=ObservationType.NOT_TESTABLE,
                role=ProbeRole.HYBRID_READINESS,
                failure=FailureCategory.TLS_HANDSHAKE_FAILED,
            )
        ],
        [
            _evidence(
                "failed-positive",
                level=5,
                observation=ObservationType.NEGOTIATED,
                role=ProbeRole.HYBRID_READINESS,
                failure=FailureCategory.TLS_HANDSHAKE_FAILED,
            )
        ],
        [
            _evidence(
                "unclassified",
                level=None,
                observation=ObservationType.NEGOTIATED,
                role=ProbeRole.HYBRID_READINESS,
            )
        ],
    ],
)
def test_unknown_kex_evidence_returns_none(records: list[Evidence]) -> None:
    assert nist_levels(records) is None


@pytest.mark.parametrize(("group", "signature"), [(3, 5), (5, 3)])
def test_certificate_category_cannot_raise_or_lower_exchange_levels(
    group: int, signature: int
) -> None:
    """The same inventory can describe two different pure-PQ coverage results."""
    evidence = [
        _evidence(
            "group",
            level=group,
            observation=ObservationType.NEGOTIATED,
            role=ProbeRole.PURE_PQ_COVERAGE,
        ),
        _evidence(
            "issuer",
            level=signature,
            observation=ObservationType.OBSERVED,
            evidence_type="tls.cert.signature",
        ),
    ]

    assert scan_nist_quantum_security_levels(evidence) == (3, 5)
    assert nist_levels(evidence) == NistLevels(negotiated=None, best_offered=group, floor=group)
