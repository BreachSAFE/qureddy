# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The issuer signs the leaf. A digest or leaf key cannot identify the signing key."""

from __future__ import annotations

import pytest

from qureddy.core.quscore import ScoreCategory, calculate_quscore
from tests._quscore_issuer import _pair, _self_signed, observed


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
    leaf = observed(signature, pem=leaf_pem)
    issuer = observed(signature, pem=issuer_pem, issuer=True)
    score = calculate_quscore([issuer, leaf])
    assert (score.certificate_algorithm, score.certificate_points) == (label, points)
    assert score == calculate_quscore([leaf, issuer])
    assert (
        next(f.source for f in score.factors if f.category == ScoreCategory.CERTIFICATE) == "leaf"
    )
    for candidate in [
        {},
        {**issuer, "observation_type": "inferred"},
        {**issuer, "failure_category": "timeout"},
        {**issuer, "asset_id": "unrelated"},
        {**issuer, "id": ""},
        observed(signature, pem=_self_signed(), issuer=True),
        observed(signature, pem="malformed", issuer=True),
    ]:
        assert calculate_quscore([leaf, candidate]).certificate_points == 0


def test_signature_claim_must_agree_with_bytes() -> None:
    leaf = observed("ML-DSA-87", pem=_self_signed())
    assert calculate_quscore([leaf]).certificate_points == 0
    assert calculate_quscore([observed("not-ML-DSA-87")]).certificate_points == 0
    assert calculate_quscore([observed("ML-DSA-87", pem="malformed")]).certificate_points == 0


def test_grade_does_not_invent_legacy_support() -> None:
    result = calculate_quscore(
        [
            {
                "observation_type": "negotiated",
                "protocol_version": "TLSv1.3",
                "negotiated_group": "X25519",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
            },
        ]
    )
    assert result.rating == "C"
    assert "legacy" not in result.rating_description.lower()
