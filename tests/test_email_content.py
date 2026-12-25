# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""MIME declarations -> scoped labels, never signature verification or decryption.

Saved examples cover only plaintext mail. RFC media types below deliberately
omit body contents to enforce the outer-header-only interpretation boundary.
"""

from __future__ import annotations

from email import policy
from email.parser import HeaderParser

import pytest

from qureddy.scanners.email.content import assess_content

PGP = 'multipart/signed; protocol="application/pgp-signature"'
CMS = "application/pkcs7-mime"


def declaration(header: str) -> str | None:
    message = HeaderParser(policy=policy.SMTPUTF8).parsestr(f"Content-Type: {header}\r\n\r\n")
    return assess_content(message)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (f"{CMS}; smime-type=signed-data", "smime_signed"),
        (f"{CMS}; smime-type=authEnveloped-data", "smime_encrypted"),
        ('Application/PKCS7-Mime;\r\n SMIME-TYPE="enveloped-data"', "smime_encrypted"),
        (f"{CMS}; name=message.p7m", "smime_opaque"),
        (f"{CMS}; smime-type=certs-only", "smime_opaque"),
        (f"{CMS}; smime-type=compressed-data", "smime_opaque"),
        (f"{CMS}; smime-type=unknown", "smime_opaque"),
        (
            'multipart/signed; protocol="application/pkcs7-signature"; boundary=one; micalg=sha-256',
            "smime_signed",
        ),
        (f'{PGP}; boundary="two"; micalg=pgp-sha256', "openpgp_signed"),
        (
            'multipart/encrypted; boundary=three; protocol="application/pgp-encrypted"',
            "openpgp_encrypted",
        ),
    ],
)
def test_outer_mime_declaration(header: str, expected: str) -> None:
    assert declaration(header) == expected


@pytest.mark.parametrize(
    "header",
    [
        "application/pgp-signature",
        "application/pkcs7-signature",
        "application/pgp-encrypted",
        "application/octet-stream; name=private.p7m",
        'multipart/mixed; protocol="application/pgp-signature"; boundary=abc',
        f"{PGP}; boundary=one",
        f"{PGP}; micalg=pgp-sha256",
        f"{PGP}; micalg=sha256; boundary=one",
        f'{PGP}; micalg="pgp-sha256,pgp-sha512"; boundary=one',
        'multipart/encrypted; protocol="application/pgp-signature"; boundary=one',
        "multipart/encrypted; protocol=application/pgp-encrypted; boundary=one",
        f"{PGP}; boundary=one; boundary=two; micalg=pgp-sha256",
        f"{CMS}; smime-type=signed-data; smime-type=enveloped-data",
        f"{CMS}\r\nContent-Type: {CMS}",
        f"{CMS}; name=" + "x" * 16384,
    ],
)
def test_ambiguous_or_unrelated_types_never_imply_a_signature(header: str) -> None:
    assert declaration(header) is None


def test_body_cannot_supply_its_own_content_type() -> None:
    message = HeaderParser(policy=policy.SMTPUTF8).parsestr(
        f"From: sender@qureddy.test\r\n\r\nContent-Type: {CMS}; smime-type=signed-data"
    )
    assert assess_content(message) is None
