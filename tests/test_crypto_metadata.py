# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression tests for the canonical OID and strength resolver (#1333)."""

from __future__ import annotations

from qureddy.core.crypto_metadata import CryptoMetadata, resolve_crypto_metadata
from qureddy.core.models import CryptoClassificationStatus, ObservationType


def _resolve(
    *,
    algorithm: str | None,
    negotiated_group: str | None = None,
    cipher_suite: str | None = None,
    key_bits: int | None = None,
    observation_type: ObservationType = ObservationType.OBSERVED,
) -> CryptoMetadata:
    return resolve_crypto_metadata(
        observation_type=observation_type,
        algorithm=algorithm,
        negotiated_group=negotiated_group,
        cipher_suite=cipher_suite,
        oid=None,
        nist_quantum_security_level=None,
        classical_security_level=None,
        key_bits=key_bits,
    )


def test_standalone_x25519_is_classified() -> None:
    metadata = _resolve(algorithm="X25519")

    assert metadata.oid == "1.3.101.110"
    assert metadata.nist_quantum_security_level == 0
    assert metadata.classical_security_level == 128
    assert metadata.classification_status is CryptoClassificationStatus.CLASSIFIED


def test_hybrid_group_has_no_fabricated_whole_group_oid() -> None:
    metadata = _resolve(algorithm="X25519MLKEM768")

    assert metadata.oid is None
    assert metadata.nist_quantum_security_level == 3
    assert metadata.classical_security_level == 128
    assert metadata.classification_status is CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE


def test_packed_suite_has_no_inherited_component_metadata() -> None:
    metadata = _resolve(
        algorithm="ECDHE-RSA-AES256-GCM-SHA384",
        cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
    )

    assert metadata.oid is None
    assert metadata.nist_quantum_security_level is None
    assert metadata.classical_security_level is None
    assert metadata.classification_status is CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE


def test_rsa_certificate_signature_uses_observed_key_size() -> None:
    metadata = _resolve(algorithm="sha256WithRSAEncryption", key_bits=2048)

    assert metadata.oid == "1.2.840.113549.1.1.11"
    assert metadata.classical_security_level == 112
    assert metadata.nist_quantum_security_level == 0


def test_unobserved_and_composite_values_are_not_guessed() -> None:
    failed = _resolve(algorithm="X25519", observation_type=ObservationType.NOT_TESTABLE)
    composite = _resolve(algorithm=None, cipher_suite="TLS_AES_256_GCM_SHA384")

    assert failed.classification_status is CryptoClassificationStatus.NOT_OBSERVED
    assert failed.oid is None
    assert composite.classification_status is CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE
    assert composite.oid is None
