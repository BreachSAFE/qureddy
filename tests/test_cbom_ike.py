# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""IKE-specific CBOM provenance and protocol-version tests."""

from __future__ import annotations

from cyclonedx.model.bom import Bom

from qureddy.core.models import ExternalToolDependency, ObservationType
from qureddy.output.cbom import _add_tool_provenance
from qureddy.output.cbom_cipher import cipher_algorithm_properties
from qureddy.output.cbom_components import _bare_protocol_version
from qureddy.output.cbom_metadata import tool_dependency_properties
from qureddy.output.cbom_native import _ike_protocol_related_refs, _ike_version
from tests._cbom_fixtures import _build_result, _render


def test_ike_protocol_version_uses_cyclonedx_major_minor_form() -> None:
    assert _bare_protocol_version("ike", "IKEv2") == "2.0"


def test_ike_cipher_projection_preserves_null_and_3des_classification() -> None:
    """Preserve explicit zero and 3DES strength in the IKE projection."""
    # IKE uses the shared cipher classifier, so these vectors guard cross-
    # protocol behavior rather than only the TLS legacy emitter.
    null = cipher_algorithm_properties("ENCR_NULL")
    triple_des = cipher_algorithm_properties("ENCR_3DES")

    assert null.primitive is not None
    assert null.primitive.value == "other"
    assert null.classical_security_level == 0
    assert triple_des.primitive is not None
    assert triple_des.primitive.value == "block-cipher"
    assert triple_des.classical_security_level == 112


def test_ike_ciphers_are_emitted_in_rendered_cbom() -> None:
    """Keep IKE cipher classifications intact through CBOM rendering."""
    # Verify the values survive the complete evidence-to-CBOM projection.
    result = _build_result()
    evidence = tuple(
        result.evidence[0].model_copy(
            update={
                "id": f"ike-{name}",
                "evidence_type": "ike.cipher",
                "observation_type": ObservationType.OFFERED,
                "protocol": "ike",
                "protocol_version": "IKEv2",
                "algorithm": name,
                "cipher_suite": None,
                "negotiated_group": None,
            }
        )
        for name in ("ENCR_NULL", "ENCR_3DES")
    )

    payload = _render(result.model_copy(update={"evidence": evidence}))
    components = {item["name"]: item for item in payload["components"]}

    assert components["ENCR_NULL"]["cryptoProperties"]["algorithmProperties"] == {
        "classicalSecurityLevel": 0,
        "nistQuantumSecurityLevel": 0,
        "primitive": "other",
    }
    assert components["ENCR_3DES"]["cryptoProperties"]["algorithmProperties"] == {
        "algorithmFamily": "3DES",
        "classicalSecurityLevel": 112,
        "cryptoFunctions": ["decrypt", "encrypt"],
        "nistQuantumSecurityLevel": 0,
        "primitive": "block-cipher",
    }
    protocol = next(
        item
        for item in payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "protocol"
    )
    related = protocol["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
    assert {item["ref"] for item in related} == {
        "crypto/algorithm/encr_null",
        "crypto/algorithm/encr_3des",
    }


def test_ike_version_accepts_already_normalized_version() -> None:
    assert _ike_version("2.0") == "2.0"


def test_ike_protocol_link_skips_other_protocol_versions() -> None:
    result = _build_result()
    evidence = result.evidence[0].model_copy(
        update={
            "evidence_type": "ike.cipher",
            "observation_type": ObservationType.OFFERED,
            "protocol": "ike",
            "protocol_version": "IKEv1",
            "algorithm": "ENCR_3DES",
            "cipher_suite": None,
            "negotiated_group": None,
        }
    )

    assert (
        _ike_protocol_related_refs(
            "2.0",
            result.model_copy(update={"evidence": (evidence,)}),
            {"crypto/algorithm/encr_3des"},
        )
        == []
    )


def test_ike_mapping_omits_cross_protocol_and_unknown_version_evidence() -> None:
    """Do not inventory an IKE transform unless its evidence is IKE-v1/v2."""
    result = _build_result()
    records = tuple(
        result.evidence[0].model_copy(
            update={
                "id": f"ike-invalid-{label}",
                "evidence_type": "ike.cipher",
                "observation_type": observation,
                "protocol": protocol,
                "protocol_version": version,
                "algorithm": "ENCR_AES_CBC",
                "cipher_suite": None,
                "negotiated_group": None,
            }
        )
        for label, protocol, version, observation in (
            ("tls", "tls", "TLSv1.3", ObservationType.OFFERED),
            ("missing-version", "ike", None, ObservationType.OFFERED),
            ("future-version", "ike", "IKEv3", ObservationType.OFFERED),
            ("not-testable", "ike", "IKEv2", ObservationType.NOT_TESTABLE),
        )
    )

    payload = _render(result.model_copy(update={"evidence": records}))

    assert "ENCR_AES_CBC" not in {item["name"] for item in payload["components"]}


def test_ike_mapping_links_ikev1_and_ikev2_assets_by_version() -> None:
    """Keep generic protocol links scoped to the matching IKE version."""
    result = _build_result()
    records = tuple(
        result.evidence[0].model_copy(
            update={
                "id": f"ike-{version}",
                "evidence_type": "ike.cipher",
                "observation_type": ObservationType.OFFERED,
                "protocol": "ike",
                "protocol_version": version,
                "algorithm": algorithm,
                "cipher_suite": None,
                "negotiated_group": None,
            }
        )
        for version, algorithm in (("IKEv1", "ENCR_3DES"), ("IKEv2", "ENCR_AES_CBC"))
    )

    payload = _render(result.model_copy(update={"evidence": records}))
    protocols = {
        item["cryptoProperties"]["protocolProperties"]["version"]: {
            relation["ref"]
            for relation in item["cryptoProperties"]["protocolProperties"].get(
                "relatedCryptographicAssets", []
            )
        }
        for item in payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "protocol"
    }

    assert protocols["1.0"] == {"crypto/algorithm/encr_3des"}
    assert protocols["2.0"] == {"crypto/algorithm/encr_aes_cbc"}


def test_ikev2_native_mapping_carries_each_transform_type() -> None:
    """Keep native ENCR, PRF, INTEG, and KE entries linked to their assets."""
    result = _build_result()
    transforms = (
        ("ike.cipher", "ENCR_AES_GCM_16", None),
        ("ike.prf", "PRF_HMAC_SHA2_256", None),
        ("ike.integrity", "AUTH_HMAC_SHA2_256_128", None),
        ("ike.dh_group", "modp2048", 14),
    )
    evidence = tuple(
        result.evidence[0].model_copy(
            update={
                "id": f"ike-native-{evidence_type}",
                "evidence_type": evidence_type,
                "observation_type": ObservationType.OFFERED,
                "protocol": "ike",
                "protocol_version": "IKEv2",
                "algorithm": algorithm,
                "ike_group_id": group_id,
                "cipher_suite": None,
                "negotiated_group": None,
            }
        )
        for evidence_type, algorithm, group_id in transforms
    )

    payload = _render(result.model_copy(update={"evidence": evidence}))
    protocol = next(
        item
        for item in payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "protocol"
    )
    native = protocol["cryptoProperties"]["protocolProperties"]["ikev2TransformTypes"]

    assert native == {
        "encr": [{"algorithm": "crypto/algorithm/encr_aes_gcm_16", "name": "ENCR_AES_GCM_16"}],
        "integ": [
            {
                "algorithm": "crypto/algorithm/auth_hmac_sha2_256_128",
                "name": "AUTH_HMAC_SHA2_256_128",
            }
        ],
        "ke": [{"algorithm": "crypto/algorithm/modp2048", "group": 14}],
        "prf": [
            {
                "algorithm": "crypto/algorithm/prf_hmac_sha2_256",
                "name": "PRF_HMAC_SHA2_256",
            }
        ],
    }


def test_external_tool_provenance_preserves_path_only_when_nondeterministic() -> None:
    dependency = ExternalToolDependency(name="ike-scan", path="/usr/bin/ike-scan", version="1.9.5")
    result = _build_result().model_copy(update={"dependencies": (dependency,)})
    bom = Bom()

    _add_tool_provenance(bom, result)

    tool = next(item for item in bom.metadata.tools.components if item.name == "ike-scan")
    properties = {item.name: item.value for item in tool.properties}
    assert properties["qureddy:collector.role"] == "external-tool-adapter"
    assert properties["qureddy:collector.path"] == "ike-scan"
    deterministic = tool_dependency_properties(dependency, reproducible=True)
    assert [item.name for item in deterministic] == ["qureddy:collector.role"]
