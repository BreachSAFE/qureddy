# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Focused, source-qualified tests for the NIST IR 8547 transition projection."""

from __future__ import annotations

from qureddy.core.nist_ir_8547 import _key_agreement_family, transition_for_algorithm
from tests._cbom_fixtures import _build_result, _render


def test_transition_matches_ecdsa_at_the_source_threshold() -> None:
    transition = transition_for_algorithm("ecdsa_secp256r1_sha256", "signature", 128)

    assert transition is not None
    assert transition.family == "ECDSA"
    assert transition.minimum_classical_security_level == 112
    assert transition.schedule == "deprecated-after-2030;disallowed-after-2035"
    assert transition.source_status == "final"
    assert transition.draft_status == "superseded-by-final"
    assert transition_for_algorithm("rsa_pss_rsae_sha256", "signature", 112) is not None


def test_transition_matches_rsa_key_establishment_at_112_bits() -> None:
    transition = transition_for_algorithm("RSA", "pke", 112)

    assert transition is not None
    assert transition.family == "RSA"
    assert transition.minimum_classical_security_level == 112


def test_transition_matches_eddsa_only_at_128_bits() -> None:
    assert transition_for_algorithm("ed25519", "signature", 128) is not None
    assert transition_for_algorithm("ed25519", "signature", 112) is None


def test_transition_rejects_unqualified_algorithms_and_hybrids() -> None:
    for group in ("secp256r1", "secp384r1", "secp521r1"):
        assert transition_for_algorithm(group, "key-agree", 128) is not None
    assert transition_for_algorithm("diffie-hellman-group14", "key-agree", 112) is not None
    assert transition_for_algorithm("unknown", "key-agree", 128) is None
    assert transition_for_algorithm("unknown", None, 128) is None
    assert transition_for_algorithm("unknown", "signature", 128) is None
    assert transition_for_algorithm("not-rsa-test", "signature", 128) is None
    assert transition_for_algorithm("not-rsa-test", "pke", 128) is None
    assert transition_for_algorithm("ecdsa_secp256r1_sha256", "key-agree", 128) is None
    assert transition_for_algorithm("vendor-rsa", "signature", 128) is None
    assert transition_for_algorithm("sha256withrsaencryption", "signature", 112) is not None
    assert transition_for_algorithm("rsa", "signature", 0) is None
    assert transition_for_algorithm("dsa", "signature", 128) is None
    assert _key_agreement_family("vendor-kex") is None
    assert transition_for_algorithm("rsa", "signature", None) is None
    assert transition_for_algorithm("X25519MLKEM768", "combiner", 128) is None
    assert transition_for_algorithm("AES-256", "block-cipher", 256) is None


def test_cbom_emits_source_qualified_transition_properties_for_standalone_kex() -> None:
    result = _build_result().model_copy(
        update={
            "evidence": (
                _build_result().evidence[0].model_copy(update={"negotiated_group": "x25519"}),
            )
        }
    )
    payload = _render(result)
    component = next(item for item in payload["components"] if item["name"] == "x25519")
    properties = {item["name"]: item["value"] for item in component["properties"]}

    assert properties["qureddy:nist.ir8547.transition"] == (
        "deprecated-after-2030;disallowed-after-2035"
    )
    assert properties["qureddy:nist.ir8547.family"] == "ECDH-MQV"
    assert properties["qureddy:nist.ir8547.source_status"] == "final"
    assert "qureddy:nist.ir8547.draft_status" not in properties


def test_cbom_does_not_mark_a_hybrid_as_a_standalone_transition() -> None:
    payload = _render(_build_result())
    component = next(item for item in payload["components"] if item["name"] == "X25519MLKEM768")
    assert not any(
        item["name"].startswith("qureddy:nist.ir8547.") for item in component["properties"]
    )
