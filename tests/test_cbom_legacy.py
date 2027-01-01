# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Unit tests for the legacy TLS cipher CBOM emitter and classifier (#303).

The ``classically_weak`` branch is unreachable on the pinned OpenSSL 3.5.7 lane,
which has 3DES, RC4, and single DES compiled out. The 1.0.2u compatibility lane
negotiates them, and it is optional at runtime, so the branch is exercised here
against cipher names directly.
"""

from __future__ import annotations

import io
import json

import pytest

from qureddy.core.ciphers import has_weak_cipher
from qureddy.core.models import Asset, Evidence, ObservationType, Readiness, Severity
from qureddy.output import cbom_cipher, cbom_legacy
from qureddy.output.cbom import render_cbom
from qureddy.output.cbom_cipher import (
    cipher_algorithm_properties,
    cipher_classical_bits,
    cipher_primitive,
    decompose_cipher_suite,
)
from qureddy.scanners.common.posture import build_scan_summary
from qureddy.scanners.tls._legacy_findings import cipher_evidence_from_legacy_result
from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult
from tests.test_output import _build_result


@pytest.mark.parametrize(
    ("name", "bits"),
    [
        ("ECDHE-RSA-AES256-GCM-SHA384", 256),
        ("ECDHE-RSA-AES192-CBC-SHA", 192),
        ("ECDHE-RSA-AES128-SHA", 128),
        ("ENCR_AES_CBC_128", 128),
        ("DES-CBC3-SHA", 112),
        ("ECDHE-RSA-CHACHA20-POLY1305", 256),
        # Families that previously returned None, so the component shipped with
        # no classicalSecurityLevel. Rating them records a strength; it does not
        # mark them weak. CAMELLIA, ARIA and SEED stay quantum_vulnerable/low;
        # RFC 5469 s4.2 marks IDEA for removal, so IDEA is classically_weak.
        # Only RC4, RC2, single DES
        # and IDEA are exclusive to the 1.0.2u lane; camellia, aria and NULL are
        # in the 3.5 corpus too.
        ("CAMELLIA128-SHA", 128),
        ("CAMELLIA256-SHA", 256),
        ("ARIA256-GCM-SHA384", 256),
        ("SEED-SHA", 128),
        ("IDEA-CBC-SHA", 128),
        ("RC4-SHA", 128),
        ("RC2-CBC-MD5", 128),
        ("DES-CBC-SHA", 56),
        # EXPORT is capped by regulation, so it must not inherit the strength of
        # the cipher it names.
        ("EXP-RC4-MD5", 40),
        ("EXP-DES-CBC-SHA", 40),
        ("EXP1024-RC4-SHA", 56),
        # A NULL suite establishes no confidentiality: zero bits, stated.
        # SSH ``none`` and IKE ``ENCR_NULL`` share this explicit zero-rating contract.
        ("NULL-MD5", 0),
        ("none", 0),
        ("ENCR_NULL", 0),
        ("ENCR_3DES", 112),
        ("ECDHE-RSA-NULL-SHA", 0),
        # No primary source for GOST's classical strength, so it stays unrated.
        ("GOST2001-GOST89-GOST89", None),
        # A size token in the name beats the family default (PR #824 review).
        ("RC4-64-MD5", 64),
        ("arcfour256", 256),
        ("arcfour128", 128),
        ("arcfour", 128),
        # "exp1024" is not a substring of the IANA "EXPORT1024" spelling.
        ("TLS_RSA_EXPORT1024_WITH_RC4_56_SHA", 56),
        ("TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", 56),
        # Triple IDEA contains "idea"; no source rates it, so it must not
        # inherit IDEA's 128.
        ("ENCR_3IDEA", None),
        # An unrecognised name rates nothing rather than guessing.
        ("AES512-SHA", None),
        ("TOTALLY-UNKNOWN-CIPHER", None),
    ],
)
def test_legacy_cipher_bits(name: str, bits: int | None) -> None:
    assert cipher_classical_bits(name) == bits


@pytest.mark.parametrize(
    ("name", "bits"),
    [
        # RFC 4253 s6.3 states the key size beside each CBC name, and RFC 4344
        # repeats it for the SDCTR spelling. Both are vendored at
        # breachsafe-standards standards/rfc/rfc4253/ and rfc4344/.
        ("twofish256-cbc", 256),
        ("twofish192-cbc", 192),
        ("twofish128-cbc", 128),
        ("serpent256-cbc", 256),
        ("serpent192-cbc", 192),
        ("serpent128-cbc", 128),
        ("twofish256-ctr", 256),
        ("twofish192-ctr", 192),
        ("twofish128-ctr", 128),
        ("serpent256-ctr", 256),
        ("serpent192-ctr", 192),
        ("serpent128-ctr", 128),
        # RFC 4253 s6.3 keeps "twofish-cbc" as a historical alias for
        # "twofish256-cbc". It carries no digits, so it needs its own rule; a
        # sized-family match would leave it unrated.
        ("twofish-cbc", 256),
        # RFC 4344 line 200 states the 128-bit key for cast128-ctr, which is
        # the size the cast128 name carries in either mode.
        ("cast128-cbc", 128),
        ("cast128-ctr", 128),
        # RFC 4253 s6.3 explicitly says Blowfish uses 128-bit keys; the same
        # family classification covers the RFC 4344 SDCTR spelling.
        ("blowfish-cbc", 128),
        ("blowfish-ctr", 128),
        # OpenSSH's vendor alias is the AES-256-CBC implementation, not an
        # arbitrary Rijndael family name (OpenSSH 7.4 cipher table).
        ("rijndael-cbc@lysator.liu.se", 256),
        # The IKEv2 registry names carry no size, so the SSH rules must leave
        # them alone. RFC 9395 s7 deprecated both in the registry.
        ("ENCR_CAST", None),
        ("ENCR_BLOWFISH", None),
    ],
)
def test_ssh_cipher_bits_from_rfc4253_and_rfc4344(name: str, bits: int | None) -> None:
    """Rate the SSH cipher names whose key size the vendored RFC text states.

    Rating a name records its strength; the weak verdict stays separate.
    The reviewed weak-marker table is independent of the strength table, so a
    rated Twofish or Serpent suite keeps its existing acceptance verdict.
    """
    assert cipher_classical_bits(name) == bits


@pytest.mark.parametrize(
    ("name", "primitive"),
    [
        ("ECDHE-RSA-AES256-GCM-SHA384", "ae"),
        ("ECDHE-RSA-CHACHA20-POLY1305", "ae"),
        ("ARIA128-GCM-SHA256", "ae"),
        ("RC4-SHA", "stream-cipher"),
        ("DES-CBC3-SHA", "block-cipher"),
        ("ECDHE-RSA-AES128-SHA", "block-cipher"),
        ("CAMELLIA256-SHA", "block-cipher"),
        ("blowfish-cbc", "block-cipher"),
        ("cast128-cbc", "block-cipher"),
        ("twofish256-cbc", "block-cipher"),
        ("serpent128-cbc", "block-cipher"),
        ("rijndael-cbc@lysator.liu.se", "block-cipher"),
        ("GOST2001-GOST89-GOST89", "block-cipher"),
        ("GOST94-GOST89-GOST89", "block-cipher"),
        ("TLS_CHACHA20_POLY1305_SHA256", "ae"),
        ("ENCR_CHACHA20_POLY1305", "ae"),
        ("chacha20", "stream-cipher"),
        ("ENCR_CHACHA20", "stream-cipher"),
        # No CycloneDX primitive describes "encrypts nothing".
        ("NULL-MD5", "other"),
        ("none", "other"),
        ("ENCR_NULL", "other"),
        ("hmac-none", "unknown"),
        ("nonexistent-cipher", "unknown"),
        # Unknown is explicit; it is not silently promoted to block-cipher.
        ("FUTURE-CIPHER-999", "unknown"),
    ],
)
def test_legacy_cipher_primitive(name: str, primitive: str) -> None:
    """Keep primitive mapping explicit for known, NULL, and future cipher names."""
    assert cipher_primitive(name).value == primitive


def test_none_is_weak_in_shared_cipher_verdict() -> None:
    """Keep SSH ``none`` weak when it enters the shared cipher verdict."""
    # The shared verdict must preserve the same weakness when the SSH adapter
    # supplies ``none`` instead of a TLS/legacy NULL suite name.
    assert has_weak_cipher(("none",)) is True


def test_idea_is_weak_in_shared_cipher_verdict() -> None:
    """RFC 5469 s4.2's SHOULD-remove status reaches CBOM verdicts."""
    assert has_weak_cipher(("IDEA-CBC-SHA",)) is True


@pytest.mark.parametrize("name", ["hmac-none", "nonexistent-cipher", "ENCR_NONE"])
def test_none_marker_does_not_match_unrelated_names(name: str) -> None:
    """Keep the exact SSH ``none`` identifier from leaking into other names."""
    assert cipher_classical_bits(name) is None
    assert cipher_primitive(name).value == "unknown"
    assert has_weak_cipher((name,)) is False


def test_unrecognized_cipher_primitive_is_explicitly_unknown() -> None:
    """Prevent an unrecognized future name from receiving a fabricated primitive."""
    assert cipher_primitive("FUTURE-CIPHER-999").value == "unknown"


def test_unrecognized_tls_cipher_suite_is_retained_in_cbom() -> None:
    """Keep observed future suites visible without inventing their strength."""
    base = _build_result()
    evidence = Evidence(
        id="unknown-suite",
        asset_id=base.assets[0].id,
        evidence_type="tls.negotiation",
        observation_type=ObservationType.NEGOTIATED,
        source="qureddy.scanners.tls",
        protocol_version="TLSv1.3",
        cipher_suite="FUTURE-CIPHER-999",
        negotiated_group="X25519",
    )
    result = base.model_copy(update={"evidence": (*base.evidence, evidence)})
    stream = io.StringIO()
    render_cbom(result, stream)
    component = next(
        item
        for item in json.loads(stream.getvalue())["components"]
        if item["name"] == "FUTURE-CIPHER-999"
    )
    properties = component["cryptoProperties"]["algorithmProperties"]
    assert properties["primitive"] == "unknown"
    assert "classicalSecurityLevel" not in properties


def test_registered_suite_decomposition_keeps_rsa_roles_separate() -> None:
    parts = decompose_cipher_suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    assert parts is not None
    assert parts.key_exchange == "RSA-PKE"
    assert parts.authentication == "RSA"
    assert parts.cipher == "3DES-EDE-CBC"
    assert parts.digest == "SHA-1"


def test_registered_psk_suite_decomposition_has_no_authentication_role() -> None:
    parts = decompose_cipher_suite("TLS_PSK_WITH_AES_128_CCM_8")
    assert parts is not None
    assert parts.key_exchange == "PSK"
    assert parts.authentication is None
    assert parts.digest is None


def test_digest_name_preserves_non_sha_tokens() -> None:
    assert cbom_cipher._digest_name("MD5") == "MD5"  # noqa: SLF001


@pytest.mark.parametrize(
    "canonical",
    ["TLS_RSA_WITH__SHA", "TLS_FUTURE_WITH_AES_128_CBC_SHA"],
)
def test_decomposition_rejects_malformed_registered_suite(
    monkeypatch: pytest.MonkeyPatch, canonical: str
) -> None:
    monkeypatch.setattr(
        cbom_cipher,
        "cipher_suite_identity",
        lambda _name: (canonical, (canonical, "0x00,0x00")),
    )
    assert decompose_cipher_suite(canonical) is None


def test_legacy_cipher_properties_carries_classical_level_never_quantum() -> None:
    props = cipher_algorithm_properties("ECDHE-RSA-AES256-GCM-SHA384")
    assert props.primitive.value == "ae"
    assert props.classical_security_level == 256
    assert props.nist_quantum_security_level == 0


def test_legacy_verdict_weak_cipher() -> None:
    verdict = {p.name: p.value for p in cbom_legacy._legacy_cipher_verdict("DES-CBC3-SHA")}  # noqa: SLF001
    assert verdict["qureddy:readiness"] == "classically_weak"
    assert verdict["qureddy:severity"] == "high"


def test_legacy_verdict_strong_classical_cipher() -> None:
    verdict = {
        p.name: p.value
        for p in cbom_legacy._legacy_cipher_verdict("ECDHE-RSA-AES256-GCM-SHA384")  # noqa: SLF001
    }
    assert verdict == {}


def _asset() -> Asset:
    return Asset(id="asset-x", asset_type="tls.endpoint", locator="h:443", display_name="h:443")


def test_cipher_evidence_offered_emits_one_per_cipher() -> None:
    result = LegacyProtocolResult(
        protocol_flag="-tls1_2",
        protocol_version="TLSv1.2",
        offered=True,
        accepted_ciphers=("AES128-SHA", "DES-CBC3-SHA"),
    )
    evidence = cipher_evidence_from_legacy_result(_asset(), result)
    assert [e.negotiated_group for e in evidence] == ["AES128-SHA", "DES-CBC3-SHA"]
    assert [e.algorithm for e in evidence] == ["AES128-SHA", "DES-CBC3-SHA"]
    assert all(e.protocol == "tls" for e in evidence)
    assert [e.cipher_suite for e in evidence] == ["AES128-SHA", "DES-CBC3-SHA"]
    assert [e.primitive for e in evidence] == ["block-cipher", "block-cipher"]
    assert all(e.nist_quantum_security_level is None for e in evidence)
    assert all(e.evidence_type == "tls.legacy.cipher" for e in evidence)


def test_cipher_evidence_not_offered_is_empty() -> None:
    result = LegacyProtocolResult(
        protocol_flag="-tls1_1", protocol_version="TLSv1.1", offered=False, accepted_ciphers=()
    )
    assert cipher_evidence_from_legacy_result(_asset(), result) == []


def test_render_emits_legacy_cipher_components_with_verdict() -> None:
    base = _build_result()
    asset_id = base.assets[0].id
    weak = Evidence(
        id="lc-weak",
        asset_id=asset_id,
        evidence_type="tls.legacy.cipher",
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.tls.legacy_probe",
        protocol="tls",
        protocol_version="TLSv1.2",
        cipher_suite="DES-CBC3-SHA",
        negotiated_group="DES-CBC3-SHA",
        notes=("accepted on TLSv1.2",),
    )
    strong = Evidence(
        id="lc-strong",
        asset_id=asset_id,
        evidence_type="tls.legacy.cipher",
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.tls.legacy_probe",
        protocol="tls",
        protocol_version="TLSv1.2",
        cipher_suite="AES256-GCM-SHA384",
        negotiated_group="AES256-GCM-SHA384",
        notes=("accepted on TLSv1.2",),
    )
    weak_finding = base.findings[0].model_copy(
        update={
            "id": "finding-weak",
            "evidence_ids": (weak.id,),
            "rule_id": "tls.legacy.cipher_weak",
            "finding_type": "tls.legacy.cipher_weak",
            "severity": Severity.HIGH,
            "readiness": Readiness.CLASSICALLY_WEAK,
            "protocol_version": "TLSv1.2",
            "negotiated_group": "DES-CBC3-SHA",
        }
    )
    result = base.model_copy(
        update={
            "evidence": (*base.evidence, weak, strong),
            "findings": (*base.findings, weak_finding),
        }
    )
    stream = io.StringIO()
    render_cbom(result, stream)
    components = {c["name"]: c for c in json.loads(stream.getvalue())["components"]}

    assert "3DES-EDE-CBC" in components
    assert "AES-256-GCM" in components
    weak_props = [
        (prop["name"], prop["value"])
        for prop in components["3DES-EDE-CBC"]["properties"]
        if prop["name"].startswith("qureddy:")
    ]
    assert weak_props.count(("qureddy:readiness", "classically_weak")) == 1
    assert weak_props.count(("qureddy:severity", "high")) == 1
    scoped_rule_ids = [
        (name, value)
        for name, value in weak_props
        if name.startswith("qureddy:finding.") and name.endswith(".rule_id")
    ]
    assert len(scoped_rule_ids) == 1
    assert scoped_rule_ids[0][1] == "tls.legacy.cipher_weak"
    strong_props = {p["name"]: p["value"] for p in components["AES-256-GCM"]["properties"]}
    assert "qureddy:readiness" not in strong_props
    assert (
        components["AES-256-GCM"]["cryptoProperties"]["algorithmProperties"][
            "nistQuantumSecurityLevel"
        ]
        == 0
    )

    protocols = {
        component["name"]: component
        for component in json.loads(stream.getvalue())["components"]
        if component.get("cryptoProperties", {}).get("assetType") == "protocol"
    }
    suites = protocols["TLSv1.2"]["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    assert {suite["name"] for suite in suites} >= {
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
    }
    weak_suite = next(suite for suite in suites if suite["name"] == "TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    assert set(weak_suite["identifiers"]) == {"DES-CBC3-SHA", "0x00,0x0A"}
    assert {
        "crypto/algorithm/3des-ede-cbc",
        "crypto/algorithm/rsa-pke",
        "crypto/algorithm/rsa",
        "crypto/algorithm/sha-1",
    } <= set(weak_suite["algorithms"])


def test_conflicting_findings_are_scoped_on_one_deduplicated_asset() -> None:
    """Keep distinct runtime verdicts queryable without merging scalar properties (#1243)."""
    base = _build_result()
    asset_id = base.assets[0].id
    first_evidence = Evidence(
        id="lc-runtime-modern",
        asset_id=asset_id,
        evidence_type="tls.legacy.cipher",
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.tls.legacy_probe",
        protocol="tls",
        protocol_version="TLSv1.2",
        cipher_suite="DES-CBC3-SHA",
        negotiated_group="DES-CBC3-SHA",
        runtime="openssl/3.5.8",
    )
    second_evidence = first_evidence.model_copy(
        update={
            "id": "lc-runtime-legacy",
            "protocol_version": "TLSv1.0",
            "runtime": "openssl-legacy/1.0.2u",
        }
    )
    first_finding = base.findings[0].model_copy(
        update={
            "id": "finding-des-modern",
            "evidence_ids": (first_evidence.id,),
            "rule_id": "tls.transport.weak",
            "finding_type": "tls.legacy.cipher_weak",
            "severity": Severity.HIGH,
            "readiness": Readiness.CLASSICALLY_WEAK,
            "runtime": first_evidence.runtime,
            "protocol_version": first_evidence.protocol_version,
            "negotiated_group": "DES-CBC3-SHA",
        }
    )
    second_finding = first_finding.model_copy(
        update={
            "id": "finding-des-legacy",
            "evidence_ids": (second_evidence.id,),
            "severity": Severity.CRITICAL,
            "runtime": second_evidence.runtime,
            "protocol_version": second_evidence.protocol_version,
        }
    )
    result = base.model_copy(
        update={
            "evidence": (first_evidence, second_evidence),
            "findings": (first_finding, second_finding),
            "summary": build_scan_summary(
                base.target,
                [first_finding, second_finding],
                [first_evidence, second_evidence],
                None,
                protocol="tls",
            ),
        }
    )

    stream = io.StringIO()
    render_cbom(result, stream)
    payload = json.loads(stream.getvalue())
    component = next(item for item in payload["components"] if item["name"] == "3DES-EDE-CBC")
    properties = component["properties"]
    generic = [
        property_
        for property_ in properties
        if property_["name"] in {"qureddy:readiness", "qureddy:severity", "qureddy:rule_id"}
    ]
    assert len(generic) == 2
    scoped = [
        property_ for property_ in properties if property_["name"].startswith("qureddy:finding.")
    ]
    assert {
        property_["value"] for property_ in scoped if property_["name"].endswith(".severity")
    } == {
        "high",
        "critical",
    }
    annotations = [
        annotation
        for annotation in payload["annotations"]
        if annotation["subjects"] == [component["bom-ref"]]
    ]
    assert len(annotations) == 2
    assert len({annotation["bom-ref"] for annotation in annotations}) == 2
    assert all("Runtime:" in annotation["text"] for annotation in annotations)
    assert all("Evidence IDs:" in annotation["text"] for annotation in annotations)


def test_render_retains_legacy_evidence_without_a_suite_field() -> None:
    base = _build_result()
    legacy = Evidence(
        id="lc-no-suite",
        asset_id=base.assets[0].id,
        evidence_type="tls.legacy.cipher",
        observation_type=ObservationType.OFFERED,
        source="qureddy.scanners.tls.legacy_probe",
        protocol="tls",
        protocol_version="TLSv1.2",
        cipher_suite=None,
        negotiated_group="FUTURE-LEGACY-CIPHER",
    )
    result = base.model_copy(update={"evidence": (*base.evidence, legacy)})
    stream = io.StringIO()
    render_cbom(result, stream)
    components = {c["name"] for c in json.loads(stream.getvalue())["components"]}
    assert "FUTURE-LEGACY-CIPHER" in components


def test_pass_order_is_the_correctness_property() -> None:
    """The four passes must run in order; row order inside a table is free.

    Running pass 3 before pass 1 misrates these three, so this pins the
    sequence that `cipher_classical_bits` documents (PR #824 review).
    """
    assert cipher_classical_bits("DES-CBC3-SHA") == 112, "3DES must beat the 'des' inside it"
    assert cipher_classical_bits("EXP-RC4-MD5") == 40, "export cap must beat RC4's 128"
    assert cipher_classical_bits("EXP1024-RC4-SHA") == 56, "exp1024 must beat the 40-bit cap"
