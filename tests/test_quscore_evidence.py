# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Verify that each TLS score is supported by the observations in its scan."""

from __future__ import annotations

import pytest

from qureddy.core.certificate import CertificateObservation
from qureddy.core.ids import canonicalize_scan_result
from qureddy.core.models import Evidence, ObservationType
from qureddy.core.quscore import ScoreCategory, calculate_quscore
from qureddy.scanners.common.posture import build_scan_summary
from tests.output_fixture import _build_result


def _session() -> dict[str, object]:
    """Reproduce the fields of the MLKEM1024-only OpenSSL loopback handshake."""
    return {
        "id": "negotiation",
        "asset_id": "endpoint",
        "evidence_type": "tls.negotiation",
        "observation_type": "negotiated",
        "protocol_version": "TLSv1.3",
        "negotiated_group": "MLKEM1024",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "handshake_signature": "ML-DSA-87",
    }


def _certificate() -> dict[str, object]:
    """Project only the public fields used for identifying the observed leaf."""
    return {
        "id": "leaf",
        "asset_id": "endpoint",
        "evidence_type": "tls.cert.signature",
        "observation_type": "observed",
        "certificate": {
            "signature_algorithm": "ML-DSA-87",
            "public_key_algorithm": "ML-DSA-87",
            "certificate_role": "leaf",
        },
    }


@pytest.mark.parametrize(
    "row",
    [
        {"evidence_type": "tls.cert.signature", "observation_type": "not_testable"},
        {**_certificate(), "observation_type": "not_testable"},
        {**_certificate(), "asset_id": "other"},
        {**_certificate(), "certificate": {"certificate_role": "leaf"}},
        {
            **_certificate(),
            "certificate": {"signature_algorithm": "ML-DSA-87", "certificate_role": "ca"},
        },
        {
            **_certificate(),
            "certificate": {"signature_algorithm": "ML-DSA-87", "chain": {"wire_index": 1}},
        },
    ],
)
def test_unavailable_leaf_cannot_inherit_handshake_signature(row: dict[str, object]) -> None:
    """A handshake, unrelated certificate or intermediate cannot establish a leaf signature."""
    result = calculate_quscore([_session(), row])
    assert result.certificate_algorithm is None
    assert result.certificate_points == 0
    assert result.score == 760
    factor = next(f for f in result.factors if f.category == ScoreCategory.CERTIFICATE)
    assert factor.points == 0
    assert "unavailable" in factor.factor


def test_certificate_credit_tracks_observed_issuer_signature() -> None:
    """The handshake signature and subject key may differ from the issuer signature."""
    row = _certificate()
    row["certificate"] = {
        "signature_algorithm": "ML-DSA-65",
        "public_key_algorithm": "ML-DSA-87",
        "chain": {"wire_index": 0},
    }
    result = calculate_quscore([_session(), row])
    assert result.certificate_algorithm == "ML-DSA-65"
    assert result.certificate_points == 65
    factor = next(f for f in result.factors if f.category == ScoreCategory.CERTIFICATE)
    assert factor.source == "leaf"


def test_canonical_score_sources_resolve_to_the_final_evidence() -> None:
    """Canonicalizing temporary collector IDs must preserve factor provenance."""
    scan = _build_result()
    certificate = CertificateObservation(
        subject="CN=localhost",
        issuer="CN=localhost",
        not_before="Dec 20 20:34:06 2026 GMT",
        not_after="Dec 21 20:34:06 2026 GMT",
        serial="01",
        signature_algorithm="ML-DSA-87",
        public_key_summary="ML-DSA-87",
        is_self_signed=True,
        is_post_quantum_signature=True,
        certificate_role="leaf",
    )
    leaf = Evidence(
        id="temporary",
        asset_id=scan.assets[0].id,
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="test",
        certificate_record=certificate,
    )
    rows = (*scan.evidence, leaf)
    summary = build_scan_summary(scan.target, [], list(rows), None, protocol="tls")
    result = canonicalize_scan_result(
        scan.model_copy(update={"evidence": rows, "summary": summary})
    )
    score = result.summary.quscore
    assert score is not None
    assert score.certificate_points == 90
    factor = next(f for f in score.factors if f.category == ScoreCategory.CERTIFICATE)
    assert factor.source == result.evidence[-1].id != leaf.id
    assert canonicalize_scan_result(result).summary.quscore == score


def test_mixed_asset_ids_cannot_bind_a_leaf() -> None:
    """A captured certificate belongs to only one endpoint."""
    other = {**_session(), "asset_id": "other"}
    result = calculate_quscore([_session(), _certificate(), other])
    assert result.certificate_points == 0
