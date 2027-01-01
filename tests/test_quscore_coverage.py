# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Exercise QuScore policy for offers, probes and historical certificate labels."""

from __future__ import annotations

import pytest

from qureddy.core.ciphers import has_weak_cipher
from qureddy.core.models import Evidence, ObservationType
from qureddy.core.quscore import ScoreCategory, calculate_quscore
from qureddy.core.vocabulary import ProbeRole
from tests.test_quscore_bugs import _leaf, _tls_scan


def _offer(asset: str, suite: str) -> Evidence:
    return Evidence(
        id=suite,
        asset_id=asset,
        source="fixture",
        evidence_type="tls.legacy.cipher",
        protocol_version="TLSv1.2",
        observation_type=ObservationType.OFFERED,
        cipher_suite=suite,
    )


@pytest.mark.parametrize(
    "state", [ObservationType.NEGOTIATED, ObservationType.OFFERED, ObservationType.NOT_TESTABLE]
)
def test_probe_role_cannot_supply_missing_version(state: ObservationType) -> None:
    session = _tls_scan().evidence[0]
    partial = session.model_copy(
        update={
            "protocol_version": None,
            "probe_role": ProbeRole.HYBRID_READINESS,
            "observation_type": state,
        }
    )
    assert calculate_quscore([partial]) is None


def test_legacy_offer_scores_the_observed_suite_only() -> None:
    offer = _offer("endpoint", "ECDHE-RSA-AES256-GCM-SHA384")
    failed = _offer("endpoint", "RC4-SHA").model_copy(
        update={"observation_type": ObservationType.NOT_TESTABLE}
    )
    result = calculate_quscore([offer, failed])
    assert result is not None
    assert result.scope == "tls_offer"
    assert [(f.category, f.points) for f in result.factors] == [
        (ScoreCategory.PROTOCOL, 70),
        (ScoreCategory.CIPHER, 88),
    ]
    assert result.weak_ciphers_found == result.pq_groups_accepted == ()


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
    """Only an observed leaf can earn issuer points on a measured transport."""
    session = _tls_scan().evidence[0]
    leaf = _leaf(session.asset_id, algorithm)
    assert calculate_quscore([leaf]) is None
    result = calculate_quscore([session, leaf, leaf])
    assert result is not None
    assert result.certificate_algorithm == label
    assert [f.points for f in result.factors if f.category == ScoreCategory.CERTIFICATE] == [points]


def test_anonymous_cipher_penalty() -> None:
    """An anonymous static DH offer exposes both cipher and exchange weaknesses."""
    score = calculate_quscore([_offer("endpoint", "TLS_DH_anon_WITH_AES_128_CBC_SHA")])
    assert score is not None
    assert score.weak_ciphers_found == ("anon",)
    assert [(f.category, f.points) for f in score.factors if f.points < 0] == [
        (ScoreCategory.CIPHER, -35),
        (ScoreCategory.EXPOSURE, -25),
    ]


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
    """Inventory preserves each weak family even when a different path is scored."""
    session = _tls_scan().evidence[0]
    score = calculate_quscore([session, _offer(session.asset_id, suite)])
    assert score is not None
    assert has_weak_cipher((suite,)) == bool(family)
    assert score.weak_ciphers_found == ((family,) if family else ())


def test_repeated_categories_charge_once_and_keep_sources() -> None:
    session = _tls_scan().evidence[0]
    offers = [
        _offer(session.asset_id, suite) for suite in ("DES-CBC3-SHA", "ECDHE-RSA-DES-CBC3-SHA")
    ]
    score = calculate_quscore([session, *offers])
    assert score is not None
    assert score == calculate_quscore([*offers[::-1], session, *offers])
    assert score.weak_ciphers_found == ("3DES",)
    assert [
        (f.points, f.source) for f in score.factors if f.category == ScoreCategory.EXPOSURE
    ] == [
        (-35, offers[0].id),
        (-25, offers[0].id),
    ]


def test_negotiated_cipher_supersedes_offer_in_either_order() -> None:
    offer = _offer("endpoint", "ECDHE-RSA-DES-CBC3-SHA")
    used = offer.model_copy(
        update={
            "id": "used",
            "evidence_type": "tls.negotiation",
            "observation_type": ObservationType.NEGOTIATED,
        }
    )
    result = calculate_quscore([used, offer])
    assert result is not None
    assert result == calculate_quscore([offer, used])
    assert result.path_source == "used"
    assert [f.points for f in result.factors if f.points < 0] == [-35]


def test_unmeasured_legacy_support_withholds_top_grade() -> None:
    rows = list(_tls_scan().evidence)
    rows[-1] = rows[-1].model_copy(update={"observation_type": ObservationType.NOT_TESTABLE})
    score = calculate_quscore(rows)
    assert score is not None
    assert (score.raw_score, score.score) == (820, 799)
    assert [f.points for f in score.factors if f.category == ScoreCategory.CIPHER] == [110]
