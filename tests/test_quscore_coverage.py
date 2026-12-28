# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Exercise QuScore policy for offers, probes and historical certificate labels."""

from __future__ import annotations

import pytest

from qureddy.core.ciphers import has_weak_cipher
from qureddy.core.quscore import calculate_quscore


@pytest.mark.parametrize(
    ("state", "points"), [("negotiated", 140), ("offered", 112), ("not_testable", 0)]
)
def test_tls13_probe_role_credits_only_successes(state: str, points: int) -> None:
    """A TLS 1.3 probe can return a partial record without a parsed protocol label."""
    result = calculate_quscore([{"observation_type": state, "probe_role": "hybrid_readiness"}])
    assert result.protocol_points == points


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
    [
        ("RSA", "RSA (issuer size unknown)", 0),
        ("ecdsa-with-SHA384", "ECDSA (issuer size unknown)", 0),
        ("unlisted", "unlisted (unscored)", 0),
        ("ML-DSA-65", "ML-DSA-65", 65),
    ],
)
def test_certificate_signature_labels(algorithm: str, label: str, points: int) -> None:
    """Only a signature on an observed leaf can earn the historical weight."""
    bare = calculate_quscore([{"signature_algorithm": algorithm}])
    assert bare.certificate_algorithm is None
    assert bare.certificate_points == 0

    row = {
        "id": "leaf",
        "asset_id": "endpoint",
        "evidence_type": "tls.cert.signature",
        "observation_type": "observed",
        "certificate": {"certificate_role": "leaf", "signature_algorithm": algorithm},
    }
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


def test_weak_cipher_label_counts_distinct_families() -> None:
    """Two 3DES suites produce one deduction. RC4 adds a second family."""
    suites = ["DES-CBC3-SHA", "ECDHE-RSA-DES-CBC3-SHA"]
    offers = [{"observation_type": "offered", "cipher_suite": suite} for suite in suites]
    one = calculate_quscore(offers * 6)
    assert one.legacy_penalty == -15
    assert any(f.factor == "1 weak cipher family" for f in one.factors)

    two = calculate_quscore([*offers, {"observation_type": "offered", "cipher_suite": "RC4-SHA"}])
    assert two.legacy_penalty == -40
    assert any(f.factor == "2 weak cipher families" for f in two.factors)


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
