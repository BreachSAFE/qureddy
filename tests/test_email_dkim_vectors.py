# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public delivery → saved selector and signed bytes → independent DKIM evidence checks."""

from __future__ import annotations

import base64
import hashlib
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

import pytest
from dkim.canonicalization import CanonicalizationPolicy  # type: ignore[import-untyped]

from qureddy.scanners.email.ed25519 import verify_ed25519
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.saved_key import read_key
from qureddy.scanners.email.verify import _signed_body

_FIXTURES = Path(__file__).parent / "fixtures/email"
_MESSAGE = _FIXTURES / "delivery.eml"
_KEY = _FIXTURES / "delivery-key.txt"


@pytest.mark.parametrize(
    ("mode", "expected"),
    [(b"simple", b"one \t two  \r\n"), (b"relaxed", b"one two\r\n")],
)
def test_body_whitespace(mode: bytes, expected: bytes) -> None:
    """RFC 6376 §§3.4.3 and 3.4.4 remove trailing empty lines in both body modes."""
    canonical = CanonicalizationPolicy.from_c_value(b"relaxed/" + mode)
    assert _signed_body(canonical, b"one \t two  \r\n\r\n\r\n", {}) == expected


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        (b"simple", b"frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="),
        (b"relaxed", b"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="),
    ],
)
def test_empty_body(mode: bytes, expected: bytes) -> None:
    """RFC 6376 §§3.4.3 and 3.4.4 publish separate SHA-256 vectors for the empty body."""
    canonical = CanonicalizationPolicy.from_c_value(b"relaxed/" + mode)
    body = _signed_body(canonical, b"", {})
    assert base64.b64encode(hashlib.sha256(body).digest()) == expected


def test_rsa_default(tmp_path: Path) -> None:
    """RFC 6376 §3.6.1 defaults an omitted k= tag to RSA."""
    key = tmp_path / "implicit-type.txt"
    text = _KEY.read_text(encoding="ascii")
    assert "k=rsa; " in text
    key.write_text(text.replace("k=rsa; ", ""), encoding="ascii")
    local = parse_message(_MESSAGE.read_bytes(), key_file=key).local
    assert local
    assert local.signatures[0].verified is True


@pytest.mark.parametrize("size", [63, 65])
def test_ed25519_size(size: int) -> None:
    """Reject adjacent invalid signature sizes before calling the external verifier."""
    with patch("qureddy.scanners.email.ed25519.run_openssl") as openssl:
        assert verify_ed25519(b"", bytes(size), bytes(32)) is False
        openssl.assert_not_called()


def test_signature_and_key_sources() -> None:
    """RFC 6376 §§3.5 and 3.6.1 separate the message signature and DNS key."""
    raw = _MESSAGE.read_bytes()
    message = BytesParser(policy=policy.default).parsebytes(raw)
    fields = str(message["DKIM-Signature"]).split(";")
    tags = dict(field.strip().split("=", 1) for field in fields if field.strip())
    encoded = "".join(tags["b"].split())
    signature = base64.b64decode(encoded, validate=True)
    assert len(signature) == 256
    assert len(encoded) == 344
    local = parse_message(raw, key_file=_KEY).local
    assert local
    (observed,) = local.signatures
    assert observed.verified is True
    assert observed.signature_sha256 == hashlib.sha256(signature).hexdigest()
    assert observed.public_key
    assert observed.public_key.spki_sha256 == hashlib.sha256(read_key(_KEY).spki).hexdigest()
