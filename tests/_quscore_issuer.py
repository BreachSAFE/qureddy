# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public certificate facts for exercising TLS signature scoring."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from functools import cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)])


def _pem(
    name: str,
    issuer: str,
    subject: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
    signer: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
) -> str:
    """Use the same digest for every curve size."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(_name(issuer))
        .public_key(subject.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=name == "Issuer", path_length=None), critical=True)
        .sign(signer, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )


@cache
def _pair(kind: str) -> tuple[str, str]:
    subject = ec.generate_private_key(ec.SECP256R1())
    signer: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    if kind == "RSA":
        signer = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    else:
        signer = ec.generate_private_key(ec.SECP384R1())
    return _pem("Leaf", "Issuer", subject, signer), _pem("Issuer", "Issuer", signer, signer)


@cache
def _self_signed() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return _pem("Leaf", "Leaf", key, key)


def observed(signature: str, *, pem: str | None = None, issuer: bool = False) -> dict[str, object]:
    """Give each certificate its own attributed evidence row."""
    return {
        "id": "issuer" if issuer else "leaf",
        "asset_id": "endpoint",
        "evidence_type": "tls.cert.signature",
        "observation_type": "observed",
        "certificate": {
            "signature_algorithm": signature,
            "certificate_role": "intermediate" if issuer else "leaf",
            "public_key_algorithm": signature,
            "pem": pem,
        },
    }


def ec_leaf() -> dict[str, object]:
    return observed("ecdsa-with-SHA256", pem=_self_signed())
