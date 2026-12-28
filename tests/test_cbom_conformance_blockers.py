# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Regression contract for the twelve CBOM blocker work items.

The source issue list predates the released 1.7.2 JSON schema and names a few
non-schema fields. These tests assert the legal 1.7.2 representation: native
crypto fields where the schema defines them, namespaced producer properties for
scan posture, and linked certificate assets instead of invented key material.
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

from qureddy.core.finding_identity import finding_hash
from qureddy.core.models import ObservationType
from qureddy.output.cbom import render_cbom
from qureddy.output.cbom_components import signature_algorithm_properties
from qureddy.output.json import render_json
from tests._cbom_fixtures import _build_result, _render
from tests.conformance.harness import official_errors, semantic_errors
from tests.test_cbom_tls_handshake import _result_with_handshake_details
from tests.test_cbom_wallet import _wallet_script_result


def test_1166_hybrid_kex_carries_nist_quantum_level() -> None:
    payload = _render(_build_result())
    hybrid = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    properties = hybrid["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "combiner"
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


def test_1352_x25519_openssl_253_bit_material_is_valid_cyclonedx() -> None:
    """Preserve OpenSSL's X25519 cryptographic length in related material (#1352)."""
    payload = _render(_result_with_handshake_details())
    material = next(
        item
        for item in payload["components"]
        if item["cryptoProperties"].get("assetType") == "related-crypto-material"
    )
    properties = material["cryptoProperties"]["relatedCryptoMaterialProperties"]

    assert payload["specVersion"] == "1.7"
    assert properties["type"] == "public-key"
    assert properties["algorithmRef"] == "crypto/algorithm/x25519"
    assert properties["size"] == 253
    assert not official_errors(payload)
    assert not semantic_errors(payload)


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


def test_642_not_offered_legacy_protocol_is_endpoint_evidence_not_inventory() -> None:
    result = _build_result()
    not_offered = result.evidence[0].model_copy(
        update={
            "id": "ev-tlsv1-disabled",
            "evidence_type": "tls.legacy.protocol",
            "observation_type": ObservationType.NOT_OFFERED,
            "protocol_version": "TLSv1",
            "cipher_suite": None,
            "negotiated_group": None,
        }
    )
    payload = _render(result.model_copy(update={"evidence": (*result.evidence, not_offered)}))
    endpoint = payload["metadata"]["component"]
    properties = {item["name"]: item["value"] for item in endpoint["properties"]}
    assert properties["qureddy:protocol.not_offered"] == "TLSv1"
    assert not any(item["name"] == "TLSv1" for item in payload["components"])
    endpoint_dependency = next(
        item for item in payload["dependencies"] if item["ref"] == "endpoint"
    )
    assert "crypto/protocol/tls-tlsv1" not in endpoint_dependency.get("provides", [])


def test_1054_ike_transform_occurrence_is_attached_to_transform_asset() -> None:
    result = _build_result()
    ike = result.evidence[0].model_copy(
        update={
            "id": "ev-ike-encr",
            "evidence_type": "ike.cipher",
            "observation_type": ObservationType.OFFERED,
            "protocol": "ike",
            "protocol_version": "IKEv2",
            "algorithm": "ENCR_AES_CBC",
            "cipher_suite": None,
            "negotiated_group": None,
        }
    )
    payload = _render(result.model_copy(update={"evidence": (*result.evidence, ike)}))
    algorithm = next(item for item in payload["components"] if item["name"] == "ENCR_AES_CBC")
    occurrence = algorithm["evidence"]["occurrences"][0]["additionalContext"]
    assert "evidence_type=ike.cipher" in occurrence
    assert "evidence_id=evidence/0001" in occurrence
    protocol = next(item for item in payload["components"] if item["name"] == "IKEv2")
    related = protocol["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
    assert {item["ref"] for item in related} >= {"crypto/algorithm/encr_aes_cbc"}


def test_959_wallet_hash_and_signature_metadata_use_legal_native_fields() -> None:
    """Use an observed P2PKH script to establish both address and checksum hashes."""
    payload = _render(_wallet_script_result("p2pkh"))
    components = {item["name"]: item for item in payload["components"]}
    signature_properties = components["ECDSA-secp256k1"]["cryptoProperties"]["algorithmProperties"]
    assert signature_properties["algorithmFamily"] == "ECDSA"
    assert signature_properties["ellipticCurve"] == "secg/secp256k1"
    for name, strength in (("SHA-256", 128), ("RIPEMD-160", 80), ("SHA-256d", 128)):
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
    assert kex["cryptoProperties"]["algorithmProperties"]["primitive"] == "combiner"


def test_standalone_ml_kem_remains_a_kem_primitive() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(update={"negotiated_group": "MLKEM768"})
    payload = _render(result.model_copy(update={"evidence": (evidence,)}))
    kex = next(item for item in payload["components"] if item["name"] == "MLKEM768")
    properties = kex["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "kem"
    assert properties["parameterSetIdentifier"] == "ML-KEM-768"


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
    cipher = next(item for item in payload["components"] if item["name"] == "AES-256-GCM")
    properties = cipher["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "ae"
    assert properties["nistQuantumSecurityLevel"] == 0
    assert properties["algorithmFamily"] == "AES"


def test_806_cipher_suite_is_decomposed_into_constituent_algorithm_refs() -> None:
    payload = _render(_build_result())
    protocol = next(item for item in payload["components"] if item["name"] == "TLSv1.3")
    suite = protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]
    assert suite["algorithms"] == [
        "crypto/algorithm/aes-256-gcm",
        "crypto/algorithm/sha-384",
    ]
    assert {item["name"] for item in payload["components"]} >= {
        "AES-256-GCM",
        "SHA-384",
        "X25519MLKEM768",
    }


def test_finding_subjects_use_protocol_assets_when_protocol_is_the_fact() -> None:
    result = _build_result()
    finding = result.findings[0].model_copy(
        update={
            "rule_id": "tls.legacy.protocol_offered",
            "protocol_version": "TLSv1.3",
            "negotiated_group": None,
        }
    )
    payload = _render(result.model_copy(update={"findings": (finding,)}))
    assert payload["annotations"][0]["subjects"] == ["crypto/protocol/tls-tlsv1.3"]


def test_finding_subjects_fall_back_to_protocol_when_no_algorithm_exists() -> None:
    result = _build_result()
    finding = result.findings[0].model_copy(
        update={
            "rule_id": "tls.scan.incomplete",
            "protocol_version": "TLSv1.3",
            "negotiated_group": None,
            "algorithm": None,
        }
    )
    payload = _render(result.model_copy(update={"findings": (finding,)}))
    assert payload["annotations"][0]["subjects"] == ["crypto/protocol/tls-tlsv1.3"]


def test_965_offline_172_conformance_gate_validates_fixture(tmp_path: Path) -> None:
    """Validate hybrid output and reject the historic misclassification as a standalone KEM."""
    gate = Path("scripts/cbom-schema-validator.py")
    artifact = tmp_path / "hybrid-tls.cdx.json"
    with artifact.open("w", encoding="utf-8") as stream:
        render_cbom(_build_result(), stream)
    command = [sys.executable, str(gate), str(artifact)]
    completed = subprocess.run(  # noqa: S603 - only the repository gate and local fixture.
        command, check=False, capture_output=True, text=True, timeout=30
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "CycloneDX 1.7.2" in completed.stdout

    payload = json.loads(artifact.read_text(encoding="utf-8"))
    hybrid = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    properties = hybrid["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "combiner"
    properties["primitive"] = "kem"
    artifact.write_text(json.dumps(payload), encoding="utf-8")
    rejected = subprocess.run(  # noqa: S603 - only the repository gate and local fixture.
        command, check=False, capture_output=True, text=True, timeout=30
    )
    assert rejected.returncode == 1
    assert "key-establishment CBOM fields disagree" in rejected.stderr
    assert "X25519MLKEM768" in rejected.stderr


def test_798_live_regression_coverage_exists() -> None:
    assert Path("tests/test_cbom_live_endpoints.py").is_file()


def test_641_finding_hash_is_stable_and_surfaced_in_cbom() -> None:
    result = _build_result()
    expected = finding_hash(result.target, result.findings[0])
    payload = _render(result)
    assert expected in payload["annotations"][0]["text"]
    subject = payload["annotations"][0]["subjects"][0]
    component = next(item for item in payload["components"] if item["bom-ref"] == subject)
    assert any(
        item["name"] == f"qureddy:finding.{expected}.readiness" for item in component["properties"]
    )
    stream = io.StringIO()
    render_json(result, stream)
    assert json.loads(stream.getvalue())["findings"][0]["finding_hash"] == expected
    assert not semantic_errors(payload)
