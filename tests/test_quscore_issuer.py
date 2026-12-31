# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The issuer signs the leaf. A digest or leaf key cannot identify the signing key."""

from __future__ import annotations

import pytest

from qureddy.core.models import Evidence, FailureCategory, ObservationType
from qureddy.core.quscore import ScoreCategory, calculate_quscore
from tests._quscore_issuer import _pair, _self_signed
from tests.test_quscore_bugs import _leaf, _tls_scan


def _observed(signature: str, pem: str | None, *, issuer: bool = False) -> Evidence:
    row = _leaf(_tls_scan().assets[0].id, signature)
    assert row.certificate is not None
    cert = row.certificate.model_copy(
        update={
            "certificate_role": "intermediate" if issuer else "leaf",
            "is_self_signed": issuer,
            "is_ca": issuer,
            "public_key_algorithm": "EC",
            "is_post_quantum_signature": False,
            "pem": pem,
        }
    )
    return row.model_copy(update={"id": "issuer" if issuer else "leaf", "certificate": cert})


@pytest.mark.parametrize(
    ("family", "signature", "label", "points"),
    [
        ("RSA", "sha256WithRSAEncryption", "RSA-3072", 25),
        ("EC", "ecdsa-with-SHA256", "ECDSA-384", 40),
    ],
)
def test_signer_size_requires_matching_issuer(
    family: str, signature: str, label: str, points: int
) -> None:
    """Verify the signer even if the subject is P-256 and the digest is SHA-256."""
    leaf_pem, issuer_pem = _pair(family)
    session = _tls_scan().evidence[0]
    leaf = _observed(signature, leaf_pem)
    issuer = _observed(signature, issuer_pem, issuer=True)
    score = calculate_quscore([session, issuer, leaf])
    assert score is not None
    assert score.certificate_algorithm == label
    assert score == calculate_quscore([leaf, issuer, session])
    factors = [f for f in score.factors if f.category == ScoreCategory.CERTIFICATE]
    assert [(f.source, f.points) for f in factors] == [(leaf.id, points)]
    for candidate in (
        issuer.model_copy(update={"observation_type": ObservationType.INFERRED}),
        issuer.model_copy(update={"failure_category": FailureCategory.TARGET_CONNECT_FAILED}),
        issuer.model_copy(update={"id": ""}),
        _observed(signature, _self_signed(), issuer=True),
        _observed(signature, "malformed", issuer=True),
    ):
        unverified = calculate_quscore([session, leaf, candidate])
        assert unverified is not None
        assert [
            f.points for f in unverified.factors if f.category == ScoreCategory.CERTIFICATE
        ] == [0]
    unrelated = issuer.model_copy(update={"asset_id": "unrelated"})
    assert calculate_quscore([session, leaf, unrelated]) is None


def test_signature_claim_must_agree_with_bytes() -> None:
    session = _tls_scan().evidence[0]
    for pem in (_self_signed(), "malformed"):
        score = calculate_quscore([session, _observed("ML-DSA-87", pem)])
        assert score is not None
        assert score.certificate_algorithm is None
        assert score.rating is None


def test_grade_does_not_invent_legacy_support() -> None:
    session = _tls_scan(group="X25519").evidence[0]
    result = calculate_quscore([session])
    assert result is not None
    assert result.rating is None
    assert result.protocols_offered == ("TLSv1.3",)
    assert "legacy" not in result.rating_description.lower()
