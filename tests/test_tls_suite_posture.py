# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""TLS suite probes can negotiate a group that the fixed group plan missed."""

from __future__ import annotations

import pytest

from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.crypto_oids import algorithm_oid
from qureddy.core.models import (
    AxisStatus,
    Evidence,
    FailureCategory,
    HndlExposure,
    ObservationType,
    ProbeRole,
    Readiness,
    ScanTarget,
)
from qureddy.core.policy import classify_evidence
from qureddy.scanners.tls._evidence import build_asset
from qureddy.scanners.tls._optional_axes import _new_group_negotiations
from qureddy.scanners.tls._summary import build_summary


def _observation(group: str | None, **updates: object) -> Evidence:
    record = Evidence(
        id="suite",
        asset_id="endpoint",
        source="openssl",
        evidence_type="tls.negotiation",
        protocol_version="TLSv1.3",
        negotiated_group=group,
        cipher_suite="TLS_AES_128_GCM_SHA256",
        observation_type=ObservationType.NEGOTIATED,
    )
    return record.model_copy(update=updates)


def _declined() -> Evidence:
    return _observation(
        None,
        id="control",
        probe_role=ProbeRole.CLASSICAL_CONTROL,
        evidence_type="tls.probe.not_offered",
        observation_type=ObservationType.NOT_OFFERED,
    )


_TARGET = ScanTarget(
    original_input="localhost", host="localhost", port=443, sni=None, locator="tls://localhost:443"
)


@pytest.mark.parametrize(
    ("group", "oid", "strength"),
    [
        ("secp256r1", "1.2.840.10045.3.1.7", 128),
        ("secp384r1", "1.3.132.0.34", 192),
        ("secp521r1", "1.3.132.0.35", 256),
    ],
)
def test_negotiated_curve_overrides_declined_group_probes(
    group: str, oid: str, strength: int
) -> None:
    evidence = [_declined(), _observation(group)]
    findings = classify_evidence(build_asset(_TARGET), evidence)
    summary = build_summary(_TARGET, findings, evidence)
    posture = summary.interpretation
    assert "tls13_not_offered" not in posture.reason_codes
    assert "classical_kex_negotiated" in posture.reason_codes
    assert posture.axes.key_exchange is AxisStatus.CLASSICAL
    assert posture.hndl_exposure is HndlExposure.AT_RISK
    assert posture.headline.startswith("Only classical")
    assert summary.readiness is posture.effective is Readiness.QUANTUM_VULNERABLE
    assert len(findings) == 1
    assert findings[0].evidence_ids == ("suite",)
    assert findings[0].nist_quantum_security_level == 0
    assert classify_key_exchange(group).classical_security_level == strength
    assert algorithm_oid(group) == oid


def test_negotiated_tls13_without_group_is_not_proof_of_a_classical_group() -> None:
    posture = build_summary(_TARGET, [], [_declined(), _observation(None)]).interpretation
    assert "tls13_not_offered" not in posture.reason_codes
    assert posture.axes.key_exchange is AxisStatus.UNKNOWN
    assert posture.hndl_exposure is HndlExposure.UNKNOWN


def test_only_new_negotiated_groups_reach_policy_once() -> None:
    primary = [_observation("X25519", id="primary"), _declined()]
    first = _observation("secp256r1")
    secondary = _observation("secp384r1", id="secondary")
    suites = [
        _observation("X25519", id="control-repeat"),
        _observation("secp256r1", observation_type=ObservationType.OFFERED),
        _observation("secp384r1", failure_category=FailureCategory.PARSE_AMBIGUOUS),
        _observation(None),
        first,
        _observation("secp256r1", id="repeat", cipher_suite="TLS_AES_256_GCM_SHA384"),
        secondary,
    ]
    assert _new_group_negotiations(primary, suites) == [first, secondary]


@pytest.mark.parametrize(
    "other",
    [
        _observation(None, protocol_version="TLSv1.2"),
        _observation(None, observation_type=ObservationType.OFFERED),
        _observation(None, failure_category=FailureCategory.PARSE_NO_GROUP),
        _observation(None, protocol="ssh"),
    ],
)
def test_unrelated_or_inconclusive_evidence_cannot_override_group_declines(
    other: Evidence,
) -> None:
    posture = build_summary(_TARGET, [], [_declined(), other]).interpretation
    assert "tls13_not_offered" in posture.reason_codes
    assert posture.axes.key_exchange is AxisStatus.NOT_TESTABLE


def test_hybrid_names_do_not_inherit_the_standalone_curve_oid() -> None:
    name = "SecP256r1MLKEM768"
    assert classify_key_exchange(name).is_hybrid
    assert algorithm_oid(name) is None
    assert classify_key_exchange("prefix-secp256r1") is None


@pytest.mark.parametrize(
    "other",
    [
        _observation("secp256r1", protocol_version="TLSv1.2"),
        _observation("secp256r1", protocol="ssh"),
        _observation("secp256r1", failure_category=FailureCategory.PARSE_AMBIGUOUS),
    ],
)
def test_ecdh_rule_requires_a_successful_tls13_observation(other: Evidence) -> None:
    assert classify_evidence(build_asset(_TARGET), [other]) == []
