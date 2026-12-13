# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression contract for the twelve CBOM blocker work items.

The source issue list predates the released 1.7.2 JSON schema and names a few
non-schema fields. These tests assert the legal 1.7.2 representation: native
crypto fields where the schema defines them, namespaced producer properties for
scan posture, and linked certificate assets instead of invented key material.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path

from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.json import render_json
from tests._cbom_fixtures import _build_result, _render
from tests.conformance.harness import official_errors, semantic_errors
from tests.test_cbom_tls_handshake import _result_with_handshake_details


def test_1166_hybrid_kex_carries_nist_quantum_level() -> None:
    payload = _render(_build_result())
    hybrid = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    properties = hybrid["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "kem"
    assert properties["algorithmFamily"] == "ML-KEM"
    assert properties["nistQuantumSecurityLevel"] == 3


def test_886_hybrid_kex_carries_classical_half_strength() -> None:
    payload = _render(_build_result())
    hybrid = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    properties = hybrid["cryptoProperties"]["algorithmProperties"]
    assert properties["classicalSecurityLevel"] == 128


def test_1167_tls_suite_carries_observed_signature_scheme() -> None:
    payload = _render(_result_with_handshake_details())
    suite = next(item for item in payload["components"] if item["name"] == "TLSv1.3")[
        "cryptoProperties"
    ]["protocolProperties"]["cipherSuites"][0]
    assert suite["tlsSignatureSchemes"] == ["rsa_pss_rsae_sha256"]


def test_1168_curve_fields_use_cyclonedx_registry_identifiers() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(update={"negotiated_group": "nistp256"})
    payload = _render(result.model_copy(update={"evidence": (evidence,)}))
    component = next(item for item in payload["components"] if item["name"] == "nistp256")
    curve = component["cryptoProperties"]["algorithmProperties"]["ellipticCurve"]
    assert curve == "nist/P-256"
    assert "/" in curve


def test_1168_key_agreement_carries_the_native_ecdh_family() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(update={"negotiated_group": "x25519"})
    payload = _render(result.model_copy(update={"evidence": (evidence,)}))
    component = next(item for item in payload["components"] if item["name"] == "x25519")
    properties = component["cryptoProperties"]["algorithmProperties"]
    assert properties["algorithmFamily"] == "ECDH"


def test_829_known_standalone_algorithm_carries_its_oid() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(update={"negotiated_group": "x25519"})
    payload = _render(result.model_copy(update={"evidence": (evidence,)}))
    x25519 = next(item for item in payload["components"] if item["name"] == "x25519")
    assert x25519["cryptoProperties"]["oid"] == "1.3.101.110"


def test_829_composite_hybrid_keeps_oid_absent() -> None:
    payload = _render(_build_result())
    hybrid = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    assert "oid" not in hybrid["cryptoProperties"]


def test_952_known_signature_scheme_carries_classical_strength() -> None:
    payload = _render(
        _result_with_handshake_details().model_copy(
            update={
                "evidence": (
                    _result_with_handshake_details()
                    .evidence[0]
                    .model_copy(update={"handshake_signature": "ecdsa_secp256r1_sha256"}),
                )
            }
        )
    )
    signature = next(
        item for item in payload["components"] if item["name"] == "ecdsa_secp256r1_sha256"
    )
    assert signature["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] == 128


def test_878_rsa_certificate_signature_inherits_linked_key_strength() -> None:
    properties = signature_algorithm_properties("sha256WithRSAEncryption", 112)
    assert properties is not None
    assert properties.classical_security_level == 112


def test_887_protocol_uses_legal_cipher_suite_contract() -> None:
    payload = _render(_build_result())
    protocol = next(item for item in payload["components"] if item["name"] == "TLSv1.3")
    properties = protocol["cryptoProperties"]["protocolProperties"]
    assert properties["cipherSuites"]
    assert "algorithmProperties" not in properties
    assert not official_errors(payload)


def test_909_unknown_suite_keeps_name_and_explicit_empty_identifiers() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(
        update={"cipher_suite": "FUTURE-CIPHER-999", "negotiated_group": "x25519"}
    )
    payload = _render(result.model_copy(update={"evidence": (evidence,)}))
    protocol = next(item for item in payload["components"] if item["name"] == "TLSv1.3")
    suite = protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]
    assert suite["name"] == "FUTURE-CIPHER-999"
    assert suite["identifiers"] == []


def test_959_wallet_hash_and_signature_metadata_use_legal_native_fields() -> None:
    base = _build_result()
    target = base.target.model_copy(
        update={
            "scheme": "btc",
            "locator": "btc://example.com:443",
            "subject": "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        }
    )
    signature = base.evidence[0].model_copy(
        update={
            "evidence_type": WALLET_SIGNATURE_EVIDENCE,
            "negotiated_group": "ECDSA-secp256k1",
            "cipher_suite": None,
        }
    )
    payload = _render(base.model_copy(update={"target": target, "evidence": (signature,)}))
    components = {item["name"]: item for item in payload["components"]}
    signature_properties = components["ECDSA-secp256k1"]["cryptoProperties"][
        "algorithmProperties"
    ]
    assert signature_properties["algorithmFamily"] == "ECDSA"
    assert signature_properties["ellipticCurve"] == "secg/secp256k1"
    for name, strength in (("SHA-256", 128), ("RIPEMD-160", 80)):
        properties = components[name]["cryptoProperties"]["algorithmProperties"]
        assert properties["primitive"] == "hash"
        assert properties["classicalSecurityLevel"] == strength
        assert {item["name"]: item["value"] for item in components[name]["properties"]}[
            "qureddy:resistance"
        ] == "collision"


def test_886_certificate_links_public_key_and_signature_assets() -> None:
    fixture = json.loads(
        Path("tests/conformance/fixtures/positive/p7-leaf-cert.cbom.json").read_text(
            encoding="utf-8"
        )
    )
    certificate = next(
        item
        for item in fixture["components"]
        if item["cryptoProperties"].get("assetType") == "certificate"
    )
    properties = certificate["cryptoProperties"]["certificateProperties"]
    assert set(properties) >= {"signatureAlgorithmRef", "subjectPublicKeyRef"}
    assert set(certificate["cryptoProperties"]) == {
        "assetType",
        "certificateProperties",
    }
    assert properties["subjectPublicKeyRef"]
    assert properties["signatureAlgorithmRef"]
    assert "keyMaterial" not in properties


def test_885_observed_kex_is_a_discrete_component() -> None:
    payload = _render(_build_result())
    kex = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    assert kex["cryptoProperties"]["assetType"] == "algorithm"
    assert kex["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"


def test_882_scan_posture_is_aggregated_as_producer_properties() -> None:
    result = _build_result()
    summary = result.summary.model_copy(
        update={"nist_quantum_security_levels": (0, 3), "nist_quantum_security_level_max": 3}
    )
    payload = _render(result.model_copy(update={"summary": summary}))
    properties = payload["metadata"]["properties"]
    values = [
        item["value"]
        for item in properties
        if item["name"] == "qureddy:scan.nist_quantum_security_level"
    ]
    assert values == ["0", "3"]
    assert {item["name"]: item["value"] for item in properties}[
        "qureddy:scan.nist_quantum_security_level_max"
    ] == "3"


def test_983_symmetric_assets_carry_explicit_zero_nist_level() -> None:
    payload = _render(_build_result())
    suite = next(item for item in payload["components"] if item["name"] == "TLS_AES_256_GCM_SHA384")
    properties = suite["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "ae"
    assert properties["nistQuantumSecurityLevel"] == 0
    assert properties["algorithmFamily"] == "AES"


def test_965_offline_172_conformance_gate_validates_fixture() -> None:
    gate = Path("scripts/cbom-schema-validator.py")
    artifact = Path("tests/conformance/fixtures/positive/p1-hybrid-tls.cbom.json")
    completed = subprocess.run(  # noqa: S603 - paths are repository-controlled test fixtures.
        [sys.executable, str(gate), str(artifact)], check=False, capture_output=True, text=True
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "CycloneDX 1.7.2" in completed.stdout


def test_798_live_regression_coverage_exists() -> None:
    assert Path("tests/test_cbom_live_endpoints.py").is_file()


def test_641_finding_hash_is_stable_and_surfaced_in_cbom() -> None:
    result = _build_result()
    expected = hashlib.sha256(
        json.dumps(
            {
                "scheme": result.target.scheme,
                "host": result.target.host.casefold(),
                "port": result.target.port,
                "sni": result.target.sni.casefold() if result.target.sni else None,
                "rule_id": result.findings[0].rule_id,
                "protocol_version": result.findings[0].protocol_version,
                "algorithm": result.findings[0].algorithm,
                "negotiated_group": result.findings[0].negotiated_group,
                "primitive": result.findings[0].primitive,
                "parameter_set_identifier": result.findings[0].parameter_set_identifier,
                "key_size": result.findings[0].key_size,
                "oid": result.findings[0].oid,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    payload = _render(result)
    assert expected in payload["annotations"][0]["text"]
    subject = payload["annotations"][0]["subjects"][0]
    component = next(item for item in payload["components"] if item["bom-ref"] == subject)
    assert {item["name"]: item["value"] for item in component["properties"]}[
        "qureddy:finding_hash"
    ] == expected
    stream = io.StringIO()
    render_json(result, stream)
    assert json.loads(stream.getvalue())["findings"][0]["finding_hash"] == expected
    assert not semantic_errors(payload)
