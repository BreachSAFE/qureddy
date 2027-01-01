# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Cross-format regression coverage for cryptographic classification parity."""

from __future__ import annotations

import io
import json
from pathlib import Path
from unittest.mock import patch

from qureddy.core.algorithm_profile import classify_key_exchange, classify_signature_algorithm
from qureddy.core.models import ProbeCommand, ProbeResult, ProbeRole, ScanResult
from qureddy.core.policy import classify_evidence
from qureddy.core.targets import parse_ssh_target
from qureddy.output.cbom import render_cbom
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.scanners.ssh.classify import classify_offered_algorithm
from qureddy.scanners.ssh.probe import SSHOffer
from qureddy.scanners.ssh.scanner import scan_ssh
from qureddy.scanners.tls._evidence import evidence_from_probe
from tests._cbom_fixtures import _build_result

_OPENSSL_FIXTURES = Path(__file__).parent / "fixtures" / "openssl"


def test_classical_kex_strength_vectors_are_protocol_neutral() -> None:
    """Named classical groups expose sourced strength independently of PQ status."""
    assert classify_key_exchange("x25519").classical_security_level == 128
    assert classify_key_exchange("ecdh-sha2-nistp384").classical_security_level == 192
    assert classify_key_exchange("x448-sha512").classical_security_level == 224
    # IKE groups 19, 20 and 21 → the existing curve profiles, with exact alias matching.
    for bits in (256, 384, 521):
        profile = classify_key_exchange(f"ecp{bits}")
        assert profile is not None
        assert profile == classify_key_exchange(f"secp{bits}r1")
    assert classify_key_exchange("ecp384-extra") is None
    assert classify_key_exchange("not-a-real-group") is None


def test_ed448_signature_strength_is_not_collapsed_to_ed25519() -> None:
    """Ed448 is 224-bit classical strength while Ed25519 is 128-bit (#1214)."""
    assert classify_signature_algorithm("Ed25519").classical_security_level == 128
    assert classify_signature_algorithm("Ed448").classical_security_level == 224


def _github_like_ssh_result() -> ScanResult:
    """Return a deterministic scan result shaped like GitHub's current SSH offer."""
    offer = SSHOffer(
        server_banner="SSH-2.0-babeld",
        kex_algorithms=("sntrup761x25519-sha512", "curve25519-sha256"),
        host_key_algorithms=("ssh-ed25519",),
        ciphers=("chacha20-poly1305@openssh.com",),
        macs=("hmac-sha2-256-etm@openssh.com",),
        compressions=("none", "zlib@openssh.com", "future-compression@example.com"),
    )
    with patch("qureddy.scanners.ssh.scanner.read_kexinit_offer", return_value=offer):
        return scan_ssh(parse_ssh_target("github.com"), timeout_seconds=1)


def test_key_exchange_classifier_rejects_embedded_known_tokens() -> None:
    """Keep server-controlled names from spoofing a recognized classical group."""
    assert classify_key_exchange("notx25519evil") is None
    assert classify_key_exchange("notcurve25519evil") is None


def test_x25519_classification_matches_json_jsonl_and_cbom() -> None:
    """Project one classified finding identically across every machine format."""
    base = _build_result()
    fixture = (_OPENSSL_FIXTURES / "brief_classical_example_com.txt").read_text()
    evidence = evidence_from_probe(
        asset=base.assets[0],
        probe=ProbeResult(
            command=ProbeCommand(executable="openssl", args=(), timeout_seconds=30),
            return_code=0,
            stdout_sha256="0" * 64,
            stderr_sha256="0" * 64,
            parser_input=fixture,
            duration_ms=1,
        ),
        expected_group="X25519",
        probe_role=ProbeRole.CLASSICAL_CONTROL,
        runtime="openssl/3.5.8",
    )
    finding = classify_evidence(base.assets[0], [evidence])[0]
    result = _build_result(evidence).model_copy(update={"findings": (finding,)})

    json_stream = io.StringIO()
    render_json(result, json_stream)
    json_document = json.loads(json_stream.getvalue())
    json_evidence = json_document["evidence"][0]
    json_finding = json_document["findings"][0]

    jsonl_stream = io.StringIO()
    render_jsonl(result, jsonl_stream)
    jsonl_finding = json.loads(jsonl_stream.getvalue().splitlines()[0])
    jsonl_metadata = jsonl_finding["info"]["metadata"]

    cbom_stream = io.StringIO()
    render_cbom(result, cbom_stream, reproducible=True)
    cbom = json.loads(cbom_stream.getvalue())
    cbom_properties = next(
        component["cryptoProperties"]["algorithmProperties"]
        for component in cbom["components"]
        if component["bom-ref"] == "crypto/algorithm/x25519"
    )

    expected = ("key-agree", 0)
    assert json_evidence["algorithm"] == "X25519"
    assert json_evidence["runtime"] == "openssl/3.5.8"
    assert (
        json_evidence["primitive"],
        json_evidence["nist_quantum_security_level"],
    ) == expected
    assert json_finding["algorithm"] == "X25519"
    assert json_finding["runtime"] == "openssl/3.5.8"
    assert (json_finding["primitive"], json_finding["nist_quantum_security_level"]) == expected
    assert (
        jsonl_metadata["primitive"],
        jsonl_metadata["nist_quantum_security_level"],
    ) == expected
    assert (
        cbom_properties["primitive"],
        cbom_properties["nistQuantumSecurityLevel"],
    ) == expected


def test_ssh_named_evidence_exposes_algorithm_classification_in_json() -> None:
    """Expose each exact SSH offer to native-JSON inventory consumers (#645)."""
    result = _github_like_ssh_result()
    stream = io.StringIO()
    render_json(result, stream)
    evidence = {
        (item["evidence_type"], item["algorithm"]): item
        for item in json.loads(stream.getvalue())["evidence"]
        if item["algorithm"] is not None
    }

    assert (
        evidence[("ssh.kex", "sntrup761x25519-sha512")]["primitive"],
        evidence[("ssh.kex", "sntrup761x25519-sha512")]["parameter_set_identifier"],
        evidence[("ssh.kex", "sntrup761x25519-sha512")]["nist_quantum_security_level"],
    ) == ("kem", "sntrup761", None)
    assert (
        evidence[("ssh.kex", "curve25519-sha256")]["primitive"],
        evidence[("ssh.kex", "curve25519-sha256")]["nist_quantum_security_level"],
    ) == ("key-agree", 0)
    assert (
        evidence[("ssh.hostkey", "ssh-ed25519")]["primitive"],
        evidence[("ssh.hostkey", "ssh-ed25519")]["nist_quantum_security_level"],
    ) == ("signature", 0)
    assert evidence[("ssh.cipher", "chacha20-poly1305@openssh.com")]["primitive"] == "ae"
    assert evidence[("ssh.mac", "hmac-sha2-256-etm@openssh.com")]["primitive"] == "mac"
    assert evidence[("ssh.compression", "none")]["primitive"] == "other"
    assert evidence[("ssh.compression", "zlib@openssh.com")]["primitive"] == "other"
    assert evidence[("ssh.compression", "future-compression@example.com")]["primitive"] == "other"

    cbom_stream = io.StringIO()
    render_cbom(result, cbom_stream, reproducible=True)
    cbom_profiles = {
        component["name"]: component["cryptoProperties"]["algorithmProperties"]
        for component in json.loads(cbom_stream.getvalue())["components"]
        if component.get("cryptoProperties", {}).get("assetType") == "algorithm"
    }
    for (_evidence_type, algorithm), item in evidence.items():
        if _evidence_type == "ssh.compression" and algorithm == "future-compression@example.com":
            assert algorithm in cbom_profiles
            continue
        profile = classify_key_exchange(algorithm)
        expected_primitive = (
            "combiner" if profile is not None and profile.is_hybrid else item["primitive"]
        )
        assert expected_primitive == cbom_profiles[algorithm]["primitive"]
        expected_level = item["nist_quantum_security_level"]
        if expected_level is None and item["primitive"] in {
            "ae",
            "block-cipher",
            "stream-cipher",
            "mac",
        }:
            expected_level = 0
        assert expected_level == cbom_profiles[algorithm].get("nistQuantumSecurityLevel")


def test_ssh_classical_alternative_exposes_its_representative_algorithm() -> None:
    """Keep an exact finding's algorithm identity alongside its classification (#645)."""
    finding = next(
        item
        for item in _github_like_ssh_result().findings
        if item.rule_id == "ssh.kex.classical_alternative_offered"
    )

    assert finding.algorithm == "curve25519-sha256"
    assert finding.negotiated_group is None


def test_unknown_ssh_offer_keeps_identity_without_fabricated_classification() -> None:
    """Preserve unknown names while leaving their classification explicitly null (#645)."""
    offer = SSHOffer(
        server_banner="SSH-2.0-test",
        kex_algorithms=("future-kex@example.com",),
        host_key_algorithms=("future-signature@example.com",),
        ciphers=(),
        macs=(),
    )
    with patch("qureddy.scanners.ssh.scanner.read_kexinit_offer", return_value=offer):
        result = scan_ssh(parse_ssh_target("test.invalid"), timeout_seconds=1)
    evidence = next(item for item in result.evidence if item.evidence_type == "ssh.kex")

    assert evidence.algorithm == "future-kex@example.com"
    assert evidence.primitive is None
    assert evidence.parameter_set_identifier is None
    assert evidence.nist_quantum_security_level is None

    host_key = next(item for item in result.evidence if item.evidence_type == "ssh.hostkey")
    assert host_key.algorithm == "future-signature@example.com"
    assert host_key.primitive is None
    cbom_stream = io.StringIO()
    render_cbom(result, cbom_stream, reproducible=True)
    component = next(
        item
        for item in json.loads(cbom_stream.getvalue())["components"]
        if item["name"] == "future-signature@example.com"
    )
    assert component["cryptoProperties"] == {"assetType": "algorithm"}


def test_non_algorithm_ssh_evidence_type_has_no_classification() -> None:
    """Keep server identity and posture evidence outside the algorithm inventory."""
    assert classify_offered_algorithm("ssh.server", "OpenSSH") is None
