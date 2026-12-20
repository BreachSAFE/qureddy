# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Exercise QuScore policy for offers, probes and historical certificate labels."""

from __future__ import annotations

import pytest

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
    [("RSA-4096", "RSA-4096", 30), ("RSA", "RSA-2048", 20), ("unlisted", "unlisted", 25)],
)
def test_certificate_signature_labels(algorithm: str, label: str, points: int) -> None:
    """Preserve signature labels and historical weights through repeated observations."""
    row = {"signature_algorithm": algorithm}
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
