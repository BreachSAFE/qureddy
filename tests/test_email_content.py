# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""MIME declarations -> scoped labels, never signature verification or decryption.

Saved examples cover only plaintext mail. RFC media types below deliberately
omit body contents to enforce the outer-header-only interpretation boundary.
"""

from __future__ import annotations

import json
from email import policy
from email.errors import MessageError
from email.parser import HeaderParser
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from qureddy.core.email_score import EmailScore
from qureddy.scanners.email.content import assess_content
from qureddy.scanners.email.eml import parse_message
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

PGP = 'multipart/signed; protocol="application/pgp-signature"'
SMIME = 'multipart/signed; protocol="application/pkcs7-signature"'
CMS = "application/pkcs7-mime"


def declaration(header: str) -> str | None:
    message = HeaderParser(policy=policy.SMTPUTF8).parsestr(f"Content-Type: {header}\r\n\r\n")
    return assess_content(message)[0]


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
    assert assess_content(message) == (None, None)


@pytest.mark.parametrize(
    ("protocol", "digest", "kind"),
    [
        (SMIME, "md5", "smime_signed"),
        (SMIME, '"sha-256, MD5, private-token"', "smime_signed"),
        (PGP, "pgp-md5", "openpgp_signed"),
    ],
)
def test_deprecated_mime_digest_is_a_declaration_only(
    protocol: str, digest: str, kind: str
) -> None:
    """Preserve the normalized declaration through evidence without credit or private data."""
    raw = (
        f"From: private-sender@qureddy.test\r\nContent-Type: {protocol};\r\n"
        f" boundary=private-boundary; micalg={digest}\r\n\r\nprivate-body"
    ).encode()
    report = import_email(None, BytesIO(raw))
    payload = report.model_dump_json()
    assert "private-" not in payload
    assert "pgp-md5" not in payload
    data = json.loads(payload)
    row = data["evidence"][0]
    assert row["email"]["content_protection"] == kind
    assert row["email"]["declared_mime_digest"] == "MD5"
    _assert_declaration_finding(report, row["id"])
    assert data["summary"]["quscore"]["signature_methods"] == []
    assert data["summary"]["quscore"]["score"] == 300
    assert any("MD5" in f["factor"] for f in data["summary"]["quscore"]["factors"])


def _assert_declaration_finding(report: ScanResult, evidence_id: str) -> None:
    """The warning identifies an unverified digest, without a signature algorithm asset."""
    (finding,) = [f for f in report.findings if f.rule_id == "email.mime"]
    assert finding.evidence_ids == (evidence_id,)
    assert finding.readiness.value == "unknown"
    assert finding.severity.value == "medium"
    assert finding.algorithm is None
    assert "deprecated MD5" in finding.title
    assert "unverified" in finding.description


@pytest.mark.parametrize(
    "header",
    [
        f"{CMS}; smime-type=signed-data; micalg=md5",
        f"{PGP}; boundary=a; micalg=md5",
        f'{PGP}; boundary=a; micalg="pgp-md5,pgp-sha256"',
        f"{SMIME}; boundary=a; micalg=pgp-md5",
        f"{SMIME}; boundary=a; micalg=md5-extra",
        f'{SMIME}; boundary=a; micalg="md5,,sha-256"',
        f"{SMIME}; boundary=a; micalg=md5; micalg=sha-256",
        f"{SMIME}; boundary=a; micalg=sha-256",
        f"{SMIME}; micalg=md5; boundary=" + "x" * 8192,
    ],
)
def test_digest_requires_an_unambiguous_protocol_specific_token(header: str) -> None:
    """Ignore unsupported, ambiguous, and oversized declarations."""
    raw = f"From: sender@qureddy.test\r\nContent-Type: {header}\r\n\r\n".encode()
    assert "declared_mime_digest" not in parse_message(raw).messages[0].model_dump()


@pytest.mark.parametrize("kind", [None, "smime_encrypted", "smime_signed"])
def test_receipt_cannot_supply_mime_digest(tmp_path: Path, kind: str | None) -> None:
    """Only an original message can support a MIME declaration."""
    row: dict[str, object] = {
        "run_id": "a" * 32,
        "author_domain": "qureddy.test",
        "message_sha256": "b" * 64,
        "dkim": [],
        "content_protection": kind,
        "declared_mime_digest": "MD5",
    }
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps({"local": row}), encoding="utf-8")
    with pytest.raises(ValueError, match=r"(?i)mime"):
        import_email(None, path)


@pytest.mark.parametrize(("protocol", "digest"), [(SMIME, "sha-1"), (PGP, "pgp-sha1")])
def test_legacy_sha1_is_scored_without_asserting_verification(protocol: str, digest: str) -> None:
    raw = (
        f"From: sender@qureddy.test\r\nContent-Type: {protocol}; boundary=one; "
        f"micalg={digest}\r\n\r\nBody"
    ).encode()
    scan = import_email(None, BytesIO(raw))
    score = scan.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.score == 300
    assert score.signature_points is None
    assert any("SHA-1" in part.factor and "unverified" in part.factor for part in score.factors)
    assert any("deprecated SHA-1" in finding.title for finding in scan.findings)


@pytest.mark.parametrize(
    "error", [MessageError, IndexError, RecursionError, ValueError, OverflowError]
)
def test_optional_mime_failure_preserves_the_author(error: type[Exception]) -> None:
    raw = b"From: sender@qureddy.test\r\nContent-Type: application/pkcs7-mime\r\n\r\n"
    with patch("qureddy.scanners.email.content._cms", side_effect=error) as inspect:
        delivery = parse_message(raw).messages[0]
    inspect.assert_called_once()
    assert delivery.author_domain == "qureddy.test"
    assert delivery.content_protection is None
    assert delivery.declared_mime_digest is None
