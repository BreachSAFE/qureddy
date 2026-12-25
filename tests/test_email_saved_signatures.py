# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Public-only controls signed independently over the exact simple/simple wire bytes."""

from __future__ import annotations

import hashlib
import json
from base64 import b64encode
from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.errors import TargetParseError
from qureddy.scanners.email.eml import parse_message
from tests.conformance.harness import official_errors, semantic_errors

if TYPE_CHECKING:
    from pathlib import Path

_HEADERS = b"From: reader@example.test\r\nSubject: Demo\r\n"
_BODY = b"Saved delivery.\r\n"
_RSA_KEY = (
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC/lKqsivaSBFcu/VmjrQRdRFIqf9XRX1bBQRcZv0RNYt"
    "qwls5X6YLw6PdIpqMm4ONdArtmWni6w7g389skth+yLoMuxDw+RPqwFf2NyoLAQB/U+ZlFWHkJDOozrEtQ"
    "BXfTE1oh/so/x4ykUPd0NVwaHXVrppwX/dhShBvNCLpemQIDAQAB"
)
_RSA_0 = (
    "kJSKfi8e+p9h3Cq3GgRmSo9iEEATk27ocZFxD5u692HVolf4+azcfpK3hVIEEUBc5vJQFnnKYGNaBqX43i"
    "Pfg7lSm+hkkBxO3XKD23lIYk4OK2Tg6757d5FCMoEBaVZh/yhDHkmd+LnKFGVctdSuvOndQbB8CvQHS3Tq"
    "tA62DqE="
)
_RSA_1 = (
    "AQnqhjCsoJuiJe6yEiaL2kobBj9LLPCgK713GL7g9zPXvvVkmV5yuPKB4cjQTJIJusk1g/+63V8qf/Z/0q"
    "XYhJO/BiIhe+fDru4m3ZgNk4DBWH+H+UQ1+2UK+wtsa7/+cbVP5rCRqlL1yEy5LTqFq7aZMrAMtlkMurcH"
    "uEgpNHA="
)
_RSA_2 = (
    "aD9sCwP7dumkLde6DEev3oGiBRC8Us7wT9YZrB0CM+rUN245XNC87IVsxDF9kUwiryezISIzAxiTbSRcRb"
    "Imsug07EdlvPWL+G72PJxBTC+wEq5oTistJ2+km+txdsVXoKZsIOee0x0zzIuyuTeFDU2EvBiExvssUHYv"
    "85Yw4E8="
)
_RSA_3 = (
    "hSrQBMroprI8oI+HjTwfzqU12oYOA4OcBgLqheIEjyrDJDrnPgQtg2EZAWDGODelk4KnH+AUQEEgCIF5oI"
    "vXKODw/KhmaQCv+6ah0lcnX2pNilfeTMOAARUjI6iMv3ZrJGfNmHxWirr51PEvfs/OmXxUyEUP9DnE9ZTe"
    "Z+6tXPM="
)
_RSA_4 = (
    "CEHsotLir+h3a94UU2jOXuqtHIBxQ5zMxxjMLLm+xOvoQmlXCaJ/+Ye1Y+OLR7NqcD/7QMLNBsRJp+w1Em"
    "SA+QG0SDCS/jvxTG8l+kBzBRyNrWVb2pfFRSLyZVKcSdsu0+ZfTOSGHrD7cXCJvoTXaukgOHfApj5P/nuv"
    "mcftF2w="
)
_ED25519_KEY = "RVC7xMNU7ThWtIAnA9k5KTXq0QWG4NVezPlYdZlqHY8="
_ED25519_0 = (
    "HPIJQNf7/UHhqmGqbpezXYVb9QkxHXPDmj+pBwc2HbK3tUaqXnNEUmUm2DHMmUnX5hP1rLQBe884UHQJpwYgCg=="
)
_ED25519_1 = (
    "9zP1yxbBPWhWYK7FFRxTmCE/OpcICyhprhEKGuBqfjOrq4mB4vWujTLxGTvD5HPNMfFt/UsnZj3iTzd+rFU1DQ=="
)
_ED25519_2 = (
    "hYJ1G/opiLoOn56HpdM0YPVBVkwoTdni1yUp9U/IMYUM8JKdFko3mWSbKgAm4MQV0qsfxbxlvfS/5eBR6nAmBA=="
)


def _key(tmp_path: Path, method: str) -> Path:
    key = _RSA_KEY if method == "rsa" else _ED25519_KEY
    owner = "check._domainkey.example.test."
    path = tmp_path / "key.txt"
    path.write_text(
        f"id 1\nopcode QUERY\nrcode NOERROR\nflags QR\n;QUESTION\n{owner} IN TXT\n"
        f';ANSWER\n{owner} 60 IN TXT "v=DKIM1; k={method}; " "p={key}"\n'
        ";AUTHORITY\n;ADDITIONAL\n",
        encoding="ascii",
    )
    return path


def _message(method: str, options: str, signed: str) -> bytes:
    bh = b64encode(hashlib.sha256(_BODY).digest()).decode()
    field = (
        f"DKIM-Signature: v=1; a={method}-sha256; d=example.test; s=check; "
        f"{options} h=from:subject; bh={bh}; b={signed}\r\n"
    )
    return field.encode() + _HEADERS + b"\r\n" + _BODY


@pytest.mark.parametrize(
    ("method", "options", "signed", "expected"),
    [
        ("rsa", "q=other:dns/txt;", _RSA_0, "pass"),
        ("rsa", "q=dns/txt : other;", _RSA_1, "pass"),
        ("rsa", "l=18;", _RSA_2, "fail"),
        ("rsa", "l=17;", _RSA_3, "pass"),
        ("rsa", "q=other;", _RSA_4, "fail"),
        ("ed25519", "", _ED25519_0, "pass"),
        ("ed25519", "l=18;", _ED25519_1, "fail"),
        ("ed25519", "q=other:dns/txt;", _ED25519_2, "pass"),
    ],
)
def test_signed_field_rules(
    tmp_path: Path, method: str, options: str, signed: str, expected: str
) -> None:
    """Even a matching hash cannot make l= larger than the 17-octet canonical body."""
    mail = _message(method, options, signed)
    local = parse_message(mail, key_file=_key(tmp_path, method)).local
    assert local
    (signature,) = local.signatures
    if method == "ed25519":
        assert signature.verifier == "dkimpy-openssl-offline"
    assert signature.verdict == expected
    assert signature.message_sha256 == hashlib.sha256(mail).hexdigest()


@pytest.mark.parametrize(("before", "after"), [(b"Demo", b"News"), (b"Saved", b"Edited")])
def test_ed25519_requires_both_digests(tmp_path: Path, before: bytes, after: bytes) -> None:
    raw = _message("ed25519", "", _ED25519_0).replace(before, after)
    local = parse_message(raw, key_file=_key(tmp_path, "ed25519")).local
    assert local
    assert local.signatures[0].verdict == "fail"


@pytest.mark.parametrize("size", [0, 31, 33])
def test_ed25519_key_octet_count(tmp_path: Path, size: int) -> None:
    """RFC 8463 §4.2 requires exactly 32 octets in p=. An empty p= revokes a key."""
    key = _key(tmp_path, "ed25519")
    key.write_text(key.read_text().replace(_ED25519_KEY, b64encode(bytes(size)).decode()))
    with pytest.raises(TargetParseError, match="saved DKIM response"):
        parse_message(_message("ed25519", "", _ED25519_0), key_file=key)


def test_key_version_must_come_first(tmp_path: Path) -> None:
    key = _key(tmp_path, "ed25519")
    key.write_text(key.read_text().replace("v=DKIM1; k=ed25519;", "k=ed25519; v=DKIM1;"))
    with pytest.raises(TargetParseError, match="saved DKIM response"):
        parse_message(_message("ed25519", "", _ED25519_0), key_file=key)


def test_verifier_dependency_failure_is_not_a_dkim_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("QUREDDY_OPENSSL", str(tmp_path / "absent"))
    with pytest.raises(TargetParseError, match="requires OpenSSL"):
        parse_message(_message("ed25519", "", _ED25519_0), key_file=_key(tmp_path, "ed25519"))


def test_verified_ed25519_cbom(tmp_path: Path) -> None:
    """The 1.7 export must retain the verified use and the distinct public key asset."""
    key = _key(tmp_path, "ed25519")
    args = ["scan", "email", "-", "--dkim-key", str(key), "--format", "cbom"]
    result = CliRunner().invoke(app, args, input=_message("ed25519", "", _ED25519_0))
    assert result.exit_code == 0, result.stderr
    bom = json.loads(result.stdout)
    assert bom["specVersion"] == "1.7"
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    components = {c["cryptoProperties"]["assetType"]: c for c in bom["components"]}
    assert components["related-crypto-material"]["name"].startswith("Ed25519-256 ")
    algorithm = components["algorithm"]
    assert algorithm["name"] == "ed25519-sha256"
    verdicts = [p["value"] for p in algorithm["properties"] if p["name"].endswith(".dkim.verdict")]
    assert verdicts == ["pass"]
