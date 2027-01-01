# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Regression tests for the canonical OID and strength resolver (#1333)."""

from __future__ import annotations

from qureddy.core.ciphers import transport_nist_level
from qureddy.core.crypto_metadata import CryptoMetadata, resolve_crypto_metadata
from qureddy.core.crypto_strength import classical_security_level_for_kex
from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.models import CryptoClassificationStatus, ObservationType
from qureddy.core.signatures import pqc_signature_standard
from tests._cbom_fixtures import _build_result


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


def test_pqc_signature_profile_remains_classified() -> None:
    metadata = _resolve(algorithm="ML-DSA-65", key_bits=256)

    assert pqc_signature_standard("ML-DSA-65") == "FIPS 204"
    assert pqc_signature_standard("ML-KEM-768") == "Unknown"
    assert metadata.oid == "2.16.840.1.101.3.4.3.18"
    assert metadata.nist_quantum_security_level == 3
    assert metadata.classical_security_level is None
    assert metadata.classification_status is CryptoClassificationStatus.CLASSIFIED


def test_classical_fallback_families_remain_source_qualified() -> None:
    diffie_hellman = _resolve(algorithm="diffie-hellman-group14", key_bits=2048)
    rsa = _resolve(algorithm="RSA", key_bits=2048)

    assert classical_security_level_for_kex("ECDHE", 384) == 192
    assert diffie_hellman.classical_security_level == 112
    assert rsa.classical_security_level == 112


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


def test_ike_transform_metadata_is_resolved_only_when_observed() -> None:
    observed = _resolve(algorithm="ENCR_3DES")
    absent = _resolve(algorithm=None, observation_type=ObservationType.OBSERVED)

    assert observed.classical_security_level == 112
    assert observed.classification_status is CryptoClassificationStatus.CLASSIFIED
    assert absent.oid is None
    assert absent.nist_quantum_security_level is None
    assert absent.classical_security_level is None
    assert absent.classification_status is CryptoClassificationStatus.UNCLASSIFIED


def test_unknown_key_size_name_does_not_inherit_strength() -> None:
    metadata = _resolve(algorithm="not-rsa", key_bits=2048)

    assert metadata.oid is None
    assert metadata.nist_quantum_security_level is None
    assert metadata.classical_security_level is None
    assert metadata.classification_status is CryptoClassificationStatus.UNCLASSIFIED

    vendor = _resolve(algorithm="vendor-ecdsa", key_bits=256)
    assert vendor.classification_status is CryptoClassificationStatus.UNCLASSIFIED


def test_canonicalization_copies_metadata_to_evidence_and_finding() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(
        update={
            "cipher_suite": None,
            "algorithm": "X25519",
            "negotiated_group": "X25519",
        }
    )
    finding = result.findings[0].model_copy(
        update={"algorithm": "X25519", "negotiated_group": "X25519"}
    )
    canonical = canonicalize_scan_result(
        result.model_copy(update={"evidence": (evidence,), "findings": (finding,)})
    )

    canonical_evidence = canonical.evidence[0]
    canonical_finding = canonical.findings[0]
    assert canonical_evidence.oid == "1.3.101.110"
    assert canonical_evidence.classical_security_level == 128
    assert canonical_evidence.classification_status is CryptoClassificationStatus.CLASSIFIED
    assert canonical_finding.oid == canonical_evidence.oid
    assert canonical_finding.classical_security_level == canonical_evidence.classical_security_level
    assert canonical_finding.classification_status is CryptoClassificationStatus.CLASSIFIED


def test_unobserved_and_composite_values_are_not_guessed() -> None:
    failed = _resolve(algorithm="X25519", observation_type=ObservationType.NOT_TESTABLE)
    composite = _resolve(algorithm=None, cipher_suite="TLS_AES_256_GCM_SHA384")

    assert failed.classification_status is CryptoClassificationStatus.NOT_OBSERVED
    assert failed.oid is None
    assert composite.classification_status is CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE
    assert composite.oid is None


def test_tls_suite_finding_and_evidence_agree_on_composite_status() -> None:
    base = _build_result()
    suite = "ECDHE-RSA-AES128-SHA"
    evidence = base.evidence[0].model_copy(
        update={"algorithm": suite, "cipher_suite": suite, "negotiated_group": None}
    )
    finding = base.findings[0].model_copy(
        update={"algorithm": suite, "protocol": "tls", "negotiated_group": None}
    )
    scan = canonicalize_scan_result(
        base.model_copy(update={"evidence": (evidence,), "findings": (finding,)})
    )
    for item in (scan.evidence[0], scan.findings[0]):
        assert item.classification_status is CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE
        assert item.oid is None
        assert item.nist_quantum_security_level is None
        assert item.classical_security_level is None


def test_ike_modp_classification_requires_a_recognized_observed_name() -> None:
    assert _resolve(algorithm="modp2048").classical_security_level == 112
    assert _resolve(algorithm="modp4096").classical_security_level is None
    assert _resolve(algorithm="modp1024-extra").classical_security_level is None
    absent = _resolve(algorithm="modp1024", observation_type=ObservationType.NOT_TESTABLE)
    assert absent.nist_quantum_security_level is None
    assert absent.classical_security_level is None


def test_transport_levels_exclude_unrecognized_and_unrelated_algorithms() -> None:
    assert transport_nist_level("hmac-sha2-256", "mac") == 0
    assert transport_nist_level("vendor", "integrity") is None
    assert transport_nist_level("vendor", "cipher") is None
    assert transport_nist_level("modp1024", "dh_group") is None
