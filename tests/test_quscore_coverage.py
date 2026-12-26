# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Exercise QuScore policy for offers, probes and historical certificate labels.

Observations in either order -> endpoint score -> factors and inventory
"""

from __future__ import annotations

import pytest

from qureddy.core.ciphers import has_weak_cipher
from qureddy.core.quscore import ScoreCategory, calculate_quscore
from tests.test_quscore_evidence import _certificate


@pytest.mark.parametrize(
    ("state", "points"), [("negotiated", 140), ("offered", 112), ("not_testable", 0)]
)
def test_tls13_probe_role_credits_only_successes(state: str, points: int) -> None:
    """A TLS 1.3 probe can return a partial record without a parsed protocol label."""
    result = calculate_quscore([{"observation_type": state, "probe_role": "hybrid_readiness"}])
    assert result.protocol_points == points
    if points:
        assert result.factors[0].factor == "TLS 1.3"


def test_group_offer_cannot_replace_the_negotiated_protocol() -> None:
    """#1452 keeps the winning group offer separate from the negotiated version."""
    offer = {
        "id": "offer",
        "observation_type": "offered",
        "protocol_version": "TLSv1.3",
        "expected_group": "MLKEM1024",
    }
    used = {
        "id": "session",
        "observation_type": "negotiated",
        "protocol_version": "TLSv1.2",
        "negotiated_group": "X25519",
    }
    result = calculate_quscore([offer, used])
    assert result == calculate_quscore([used, offer])
    assert result == calculate_quscore([used, offer, offer, used])
    assert result.pq_groups_accepted == ["X25519"]
    kex = next(f for f in result.factors if f.category is ScoreCategory.PQ_KEX)
    assert (kex.factor, kex.source, kex.points) == ("ML-KEM-1024 (offered)", "offer", 144)
    assert result.protocols_offered == ["TLSv1.2", "TLSv1.3"]
    assert result.protocol_points == 70


@pytest.mark.parametrize(("version", "penalty"), [("TLSv1", -30), ("TLSv1.1", -20)])
def test_negotiated_version_supersedes_duplicate_offer(version: str, penalty: int) -> None:
    """A repeated offer cannot reduce or duplicate the negotiated penalty."""
    offer = {"observation_type": "offered", "protocol_version": version}
    used = {**offer, "observation_type": "negotiated"}
    result = calculate_quscore([offer, used, offer])
    assert result == calculate_quscore([used, offer, used])
    assert result.legacy_penalty == penalty
    if version == "TLSv1.1":
        assert result.factors[0].factor == "TLS 1.1"


def test_reported_protocol_takes_precedence_over_the_probe_role() -> None:
    """The requested version cannot replace the actual negotiated version."""
    row = {
        "observation_type": "negotiated",
        "protocol_version": "TLSv1.2",
        "probe_role": "classical_control",
    }
    result = calculate_quscore([row])
    assert result.protocols_offered == ["TLSv1.2"]
    assert result.protocol_points == 70


def test_zero_point_protocol_still_discloses_an_unavailable_leaf() -> None:
    """#1450 requires a missing-leaf explanation even when the version earns zero."""
    session = {"observation_type": "negotiated", "protocol_version": "TLSv1"}
    unavailable = {"evidence_type": "tls.cert.signature", "observation_type": "not_testable"}
    result = calculate_quscore([session, unavailable])
    assert result.protocol_points == 0
    factor = next(f for f in result.factors if f.category is ScoreCategory.CERTIFICATE)
    assert (factor.points, factor.source) == (0, None)
    assert "unavailable" in factor.factor


def test_legacy_offer_requires_a_supported_group_and_cipher() -> None:
    """An unrecognized group and an unavailable handshake cannot earn points."""
    result = calculate_quscore(
        [
            {
                "observation_type": "offered",
                "expected_group": "unrecognized",
                "protocol_version": "TLSv1.2",
                "cipher_suite": "AES256-GCM-SHA384",
            },
            {
                "observation_type": "not_testable",
                "expected_group": "MLKEM1024",
                "protocol_version": "TLSv1.3",
                "cipher_suite": "RC4-SHA",
            },
        ]
    )
    assert result.protocol_points == 70
    assert result.pq_kex_points == 0
    assert result.cipher_points == 88
    assert result.weak_ciphers_found == []


@pytest.mark.parametrize(
    ("algorithm", "label", "points"),
    [("RSA-4096", "RSA-4096", 30), ("RSA", "RSA-2048", 20), ("unlisted", "unlisted", 25)],
)
def test_certificate_signature_labels(algorithm: str, label: str, points: int) -> None:
    """Preserve signature labels and historical weights through repeated observations."""
    row = _certificate(algorithm)
    result = calculate_quscore([row, row])
    assert result.certificate_algorithm == label
    assert result.certificate_points == points


def test_anonymous_cipher_penalty() -> None:
    """An anonymous suite loses the negotiated anonymous penalty."""
    result = calculate_quscore(
        [{"observation_type": "negotiated", "cipher_suite": "TLS_DH_anon_WITH_AES_128_CBC_SHA"}]
    )
    assert result.weak_ciphers_found == ["anon"]
    assert result.legacy_penalty == -50


@pytest.mark.parametrize(
    ("suite", "family"),
    [
        ("IDEA-CBC-SHA", "IDEA"),
        ("RC4-SHA", "RC4"),
        ("RC2-CBC-MD5", "RC2"),
        ("DES-CBC3-SHA", "3DES"),
        ("TLS_DH_anon_WITH_AES_128_CBC_SHA", "anon"),
        ("ADH-AES256-GCM-SHA384", "anon"),
        ("NONE", "NULL"),
        ("TLS_AES_256_GCM_SHA384", None),
    ],
)
def test_cipher_factor_agrees_with_registry(suite: str, family: str | None) -> None:
    """Only measured suites passing the shared classifier can earn the full bonus."""
    score = calculate_quscore([{"observation_type": "negotiated", "cipher_suite": suite}])
    assert has_weak_cipher((suite,)) == bool(family)
    assert score.weak_ciphers_found == ([family] if family else [])
    assert score.clean_legacy_bonus == (15 if family else 30)
    assert any(f.factor == "Zero weak ciphers" for f in score.factors) == (family is None)


def test_negotiated_cipher_supersedes_offer_in_either_order() -> None:
    """A duplicate offer cannot charge a second penalty for one weakness."""
    offer = {"observation_type": "offered", "cipher_suite": "RC4-SHA"}
    used = {**offer, "observation_type": "negotiated"}
    result = calculate_quscore([used, offer])
    assert result == calculate_quscore([offer, used])
    assert result.legacy_penalty == -50


def test_unmeasured_legacy_support_withholds_clean_bonus() -> None:
    """An interrupted sweep leaves cipher coverage incomplete."""
    result = calculate_quscore(
        [
            {"observation_type": "negotiated", "cipher_suite": "TLS_AES_256_GCM_SHA384"},
            {"evidence_type": "tls.legacy.protocol", "observation_type": "not_testable"},
        ]
    )
    assert result.clean_legacy_bonus == 0
    assert result.cipher_points == 110
