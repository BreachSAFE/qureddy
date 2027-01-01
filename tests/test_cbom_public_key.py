# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Regression tests for endpoint public-key CBOM classification."""

from __future__ import annotations

import json

import pytest

from qureddy.core.certificate import CertificateDetails
from qureddy.core.models import Evidence, ObservationType
from qureddy.output.cbom_public_key import classify_public_key
from qureddy.scanners.tls._cert_findings import evidence_from_certificate
from tests._cbom_fixtures import _build_result, _render, _rsa_certificates


@pytest.mark.parametrize(
    ("bits", "strength"),
    [(1024, 80), (2048, 112), (3072, 128), (7680, 192), (15360, 256)],
)
def test_rsa_nist_table2_strengths_are_preserved(bits: int, strength: int) -> None:
    """Every explicit RSA row from NIST SP 800-57 Table 2 remains mapped."""
    asset = classify_public_key("rsaEncryption", bits)

    assert asset is not None
    assert asset.properties.classical_security_level == strength


def test_rsa_4096_cbom_omits_interpolated_classical_strength() -> None:
    """Issue #531: do not attribute an off-table RSA-4096 value to NIST."""
    certificate = CertificateDetails(
        subject="CN=example.com",
        issuer="CN=Example CA",
        not_valid_before="2026-07-17T07:18:11+00:00",
        not_valid_after="2027-07-17T07:18:11+00:00",
        serial_number="0123456789ABCDEF",
        signature_algorithm="sha256WithRSAEncryption",
        public_key_algorithm="rsaEncryption",
        public_key_bits=4096,
        is_self_signed=False,
        is_post_quantum_signature=False,
    )
    evidence = Evidence(
        id="ev-cert-rsa4096",
        asset_id="asset-1",
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="qureddy.scanners.tls.cert_sig",
        algorithm=certificate.signature_algorithm,
        certificate=certificate,
    )
    base = _build_result()
    payload = _render(base.model_copy(update={"evidence": (*base.evidence, evidence)}))
    component = next(item for item in payload["components"] if item["name"] == "RSA-4096")
    properties = component["cryptoProperties"]["algorithmProperties"]

    assert "classicalSecurityLevel" not in properties
    assert properties["nistQuantumSecurityLevel"] == 0


@pytest.mark.parametrize("self_signed", [True, False, None])
def test_issuer_signature_never_borrows_an_unverified_subject_key(self_signed: bool | None) -> None:
    certificate = _rsa_certificates(self_signed=self_signed)[0]
    base = _build_result()
    item = evidence_from_certificate(base.assets[0], certificate, runtime="openssl")
    result = base.model_copy(update={"evidence": (*base.evidence, item)})
    payload = _render(result)
    by_name = {
        c["name"]: c["cryptoProperties"] for c in payload["components"] if "cryptoProperties" in c
    }
    assert by_name["RSA-2048"]["algorithmProperties"]["classicalSecurityLevel"] == 112
    signature = by_name["sha256WithRSAEncryption"]
    assert item.key_bits == (2048 if self_signed else None)
    assert signature["algorithmProperties"].get("classicalSecurityLevel") == (
        112 if self_signed else None
    )
    guidance = [
        json.loads(p["value"])
        for c in payload["components"]
        if c["name"] == "sha256WithRSAEncryption"
        for p in c.get("properties", [])
        if p["name"] == "breachsafe:nist.guidance"
    ]
    signer = next(g for g in guidance if g["role"] == "authentication")
    assert signer.get("parameters", {}).get("modulus_bits") == (2048 if self_signed else None)
    assert signer["by_use"]["sign"]["resolution"] == (
        "resolved" if self_signed else "insufficient-parameters"
    )
