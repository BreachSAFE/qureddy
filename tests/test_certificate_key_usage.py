# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Exercise certificate key usage independently of issuer and TLS group choices."""

from __future__ import annotations

import json

import pytest

from qureddy.cli._render import _render_projection_files
from qureddy.scanners.tls._presented_chain import presented_chain
from qureddy.scanners.tls.cert_probe import parse_certificate
from tests._cbom_fixtures import _build_result
from tests.test_cert_findings import _certificate
from tests.test_cert_probe import FIXTURE_PEM, _x509_fixture

_RULE = "tls.cert.mldsa_invalid_key_usage"


@pytest.mark.parametrize(
    ("extension", "expected"),
    [
        (
            "X509v3 Key Usage: critical\n    Digital Signature, Key Encipherment",
            ["digitalSignature", "keyEncipherment"],
        ),
        ("X509v3 Key Usage:\n    Digital Signature", ["digitalSignature"]),
        (
            "X509v3 Key Usage: critical\n    Non Repudiation, Certificate Sign, CRL Sign",
            ["nonRepudiation", "keyCertSign", "cRLSign"],
        ),
        (
            "X509v3 Key Usage:\n    Data Encipherment, Key Agreement, Encipher Only, Decipher Only",
            ["dataEncipherment", "keyAgreement", "encipherOnly", "decipherOnly"],
        ),
        ("X509v3 Extended Key Usage:\n    TLS Web Server Authentication", None),
        ("Subject: CN = X509v3 Key Usage:\n    Key Encipherment", None),
        ("X509v3 Key Usage:\n    Unknown", None),
        ("", None),
    ],
)
def test_key_usage_preserves_observed_bits_only(
    monkeypatch: pytest.MonkeyPatch, extension: str, expected: list[str] | None
) -> None:
    """Read just the complete extension from the existing certificate transcript."""

    def x509(openssl: str, pem: str, flag: str, *, timeout_seconds: int) -> str:
        text = _x509_fixture(openssl, pem, flag, timeout_seconds=timeout_seconds)
        return f"{text}\n    {extension}\n" if flag == "-text" else text

    monkeypatch.setattr("qureddy.scanners.tls.cert_probe._x509", x509)
    monkeypatch.setattr("qureddy.scanners.tls.cert_probe._is_self_signed", lambda *a, **kw: True)
    cert = parse_certificate("openssl", FIXTURE_PEM)
    details = cert.public_details().model_dump(mode="json")
    if expected is None:
        assert "key_usage" not in details
    else:
        assert details["key_usage"] == expected


@pytest.mark.parametrize(
    ("subject_key", "signature", "usage", "violation"),
    [
        ("ML-DSA-87", "sha256WithRSAEncryption", ("digitalSignature", "keyEncipherment"), True),
        ("ML-DSA-65", "ML-DSA-87", ("dataEncipherment",), True),
        ("ML-DSA-44", "ML-DSA-87", ("keyAgreement", "encipherOnly", "decipherOnly"), True),
        ("ML-DSA-87", "UNKNOWN", ("keyEncipherment",), True),
        ("ML-DSA-87", "ML-DSA-87", ("digitalSignature",), False),
        ("ML-DSA-87", "ML-DSA-87", None, False),
        ("rsaEncryption", "ML-DSA-87", ("keyEncipherment",), False),
        (None, "ML-DSA-87", ("keyEncipherment",), False),
    ],
)
def test_prohibited_usage_depends_on_subject_key(
    subject_key: str | None, signature: str, usage: tuple[str, ...] | None, violation: bool
) -> None:
    """An issuer algorithm alone cannot establish a restriction on the subject key."""
    result = _build_result()
    cert = _certificate(
        public_key_algorithm=subject_key, signature_algorithm=signature, key_usage=usage
    )
    evidence, findings = presented_chain(
        result.assets[0], [(cert, "")], runtime="openssl", now=None
    )
    flagged = [row for row in findings if row.rule_id == _RULE]
    assert len(flagged) == int(violation)
    if violation:
        assert flagged[0].evidence_ids == (evidence[0].id,)
        assert flagged[0].algorithm == subject_key
        for bit in usage or ():
            if bit != "digitalSignature":
                assert bit in flagged[0].description


def test_usage_finding_projects_on_affected_certificate() -> None:
    """The usage rule belongs to the specific certificate, even in a mixed chain."""
    result = _build_result()
    leaf = _certificate(public_key_algorithm="ML-DSA-87", key_usage=("digitalSignature",))
    issuer = _certificate(
        subject="CN=Intermediate",
        public_key_algorithm="ML-DSA-87",
        key_usage=("keyCertSign", "keyEncipherment"),
        serial="02",
    )
    evidence, findings = presented_chain(
        result.assets[0],
        [(leaf, ""), (issuer, "")],
        runtime="openssl",
        now=None,
    )
    files = _render_projection_files(
        result.model_copy(update={"evidence": tuple(evidence), "findings": findings}),
        reproducible=True,
        compact=False,
    )
    scan = json.loads(files["scan.json"])
    (finding,) = (row for row in scan["findings"] if row["rule_id"] == _RULE)
    assert finding["evidence_ids"] == [evidence[1].id]
    assert "chain[1]" in finding["title"]
    assert "keyEncipherment" in files["scan.rich.txt"]
    records = [json.loads(line) for line in files["scan.jsonl"].splitlines()]
    (record,) = (row for row in records if row.get("template-id") == _RULE)
    assert record["info"]["metadata"]["evidence_ids"] == finding["evidence_ids"]
    bom = json.loads(files["scan.cdx.json"])
    (annotation,) = (row for row in bom["annotations"] if _RULE in row["text"])
    assert annotation["subjects"] == ["crypto/certificate/chain-1"]
    component = next(row for row in bom["components"] if row["bom-ref"] in annotation["subjects"])
    assert component["cryptoProperties"]["certificateProperties"]["certificateExtensions"] == [
        {"commonExtensionName": "keyUsage", "commonExtensionValue": "keyCertSign,keyEncipherment"}
    ]
