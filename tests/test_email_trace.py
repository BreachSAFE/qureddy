# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Outer message trace fields are declarations. Never score them as SMTP observations."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.scanners.email.report import import_email

_FROM = b"From: person@qureddy.test\r\n"
_END = b"\r\nBody\r\n"
_FIXTURES = Path(__file__).parent / "fixtures" / "email"


def test_trace_counts_do_not_create_transport_evidence() -> None:
    trace = (
        b"Received: from private.test (with ESMTPS) by mx.test\r\n with SMTP; date\r\n"
        b"Received: from private.test by mx.test with ESMTPSA id 123; date\r\n"
        b"Received: from private.test by mx.test with UTF8SMTP; date\r\n"
        b"Received: from private.test by mx.test with UTF8SMTPS; date\r\n"
        b"Received: from private.test by mx.test via HTTPS; date\r\n"
    )
    result = import_email(None, BytesIO(trace + _FROM + _END))
    item = next(f for f in result.findings if f.rule_id == "email.received")
    assert "TLS declared: 2." in item.description
    assert "TLS marker absent: 2." in item.description
    assert "Other: 1." in item.description
    assert "private" not in result.model_dump_json()
    assert all(row.protocol != "tls" for row in result.evidence)
    assert result.summary.quscore.transport == "unreported"


@pytest.mark.parametrize(
    "value",
    [
        b"from private.test (with ESMTPS) by mx.test",
        b'from private.test by mx.test for "with ESMTPS"',
        b"from private.test by mx.test with ESMTPS with SMTP",
        b"from private.test by mx.test with ESMTPS-unknown",
        b"from private.test by mx.test (with ESMTPS",
    ],
)
def test_ambiguous_received_has_no_tls_claim(value: bytes) -> None:
    msg = b"Received: " + value + b"; date\r\n" + _FROM + _END
    report = import_email(None, BytesIO(msg))
    item = next(f for f in report.findings if f.rule_id == "email.received")
    assert "TLS declared: 0." in item.description
    assert "Other: 1." in item.description


@pytest.mark.parametrize(
    ("mail", "detail"),
    [
        (b"body only", "From header"),
        (b"From: private\x00@qureddy.test\r\n" + _END, "NUL"),
        (
            _FROM
            + b"DKIM-Signature: v=1; b=private; d=qureddy.test; s=key; a=rsa-sha256; h=from\r\n"
            + _END,
            "bh=",
        ),
    ],
)
def test_actionable_private_rejection(mail: bytes, detail: str) -> None:
    result = CliRunner().invoke(app, ["scan", "email", "-", "--offline"], input=mail)
    assert result.exit_code == 4
    assert not result.stdout
    assert detail in result.stderr
    assert "private" not in result.stderr


def test_delivery_trace_requires_original_mail(tmp_path: Path) -> None:
    payload = json.loads((_FIXTURES / "delivery.json").read_bytes())
    payload["local"]["received_protocols"] = ["tls_claim"]
    path = tmp_path / "import.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match="original message"):
        import_email(None, path)


def test_recipient_metadata_stays_private() -> None:
    extra = (
        b"Bcc: secret@hidden.test\r\nX-Original-To: unseen@hidden.test\r\nX-Injected: unrelated\r\n"
    )
    report = import_email(None, BytesIO(_FROM + extra + _END))
    data = report.model_dump_json()
    for token in ("secret", "unseen", "hidden.test", "unrelated"):
        assert token not in data
    assert not any(f.rule_id == "email.received" for f in report.findings)


def test_two_complete_headers_are_parsed_independently() -> None:
    original = (_FIXTURES / "delivery.eml").read_bytes()
    header, _, _ = original.partition(b"\r\nFrom:")
    alternate = header.replace(b"s=delivery", b"s=other").replace(b"b=fH", b"b=ZH")
    result = import_email(None, BytesIO(alternate + b"\r\n" + original))
    assert len(result.dkim_by_evidence()) == 2


def test_tls_only_trace_has_no_plaintext_caveat() -> None:
    trace = b"Received: from sender.test by mx.test with ESMTPS; date\r\n"
    result = import_email(None, BytesIO(trace + trace + _FROM + _END))
    item = next(f for f in result.findings if f.rule_id == "email.received")
    assert "TLS declared: 2." in item.description
    assert "plaintext" not in item.description.lower()
    assert "relay claims" in item.description
    assert result.summary.quscore.transport == "unreported"
