# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Replay the signed loopback delivery with its captured public key and no network."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import dns.message
import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email import DKIMSignature
from qureddy.core.errors import TargetParseError
from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email
from qureddy.scanners.email.saved_key import read_key
from tests._email_score import assert_email_score
from tests.conformance.harness import official_errors, semantic_errors

_DIR = Path(__file__).parent / "fixtures/email"
_MESSAGE = _DIR / "delivery.eml"
_KEY = _DIR / "delivery-key.txt"
_RECEIPT = _DIR / "delivery.json"


def test_original_delivery_matches_receipt() -> None:
    expected = json.loads(_RECEIPT.read_bytes())["local"]["dkim"]
    args = ["--email", str(_MESSAGE), "--dkim-key", str(_KEY), "--format", "json"]
    with patch("socket.socket", side_effect=AssertionError("network access")):
        run = CliRunner().invoke(app, args)
    assert run.exit_code == 0, run.stderr
    scan = ScanResult.model_validate_json(run.stdout)
    assert_email_score(scan, "message", "graded")
    assert scan.target.host == "qureddy.test"
    assert scan.target.port is None
    sig = next(e for e in scan.evidence if isinstance(e.email, DKIMSignature))
    assert sig.source == "Checked against supplied DKIM key"
    assert sig.email.verified is True
    assert sig.email.verified_at
    assert sig.email.verifier == "dkimpy-offline"
    assert sig.email.signature_sha256 == expected["signature_sha256"]
    assert sig.email.message_sha256 == expected["message_sha256"]
    assert sig.email.public_key.model_dump() == expected["public_key"]
    assert sig.key_bits == 2048
    assert all(e.protocol == "email" for e in scan.evidence)
    for marker in ("sender@", "inbox@", "One local delivery", "MIIBIjAN", "fHHTVKEq"):
        assert marker not in run.output


def test_modified_body_is_a_negative_result() -> None:
    args = ["scan", "email", "qureddy.test", "--evidence", "-", "--dkim-key", str(_KEY)]
    changed = _MESSAGE.read_bytes().replace(b"One local", b"Two local")
    result = CliRunner().invoke(app, [*args, "--format", "json"], input=changed)
    assert result.exit_code == 0, result.stderr
    scan = ScanResult.model_validate_json(result.stdout)
    signature = next(e.email for e in scan.evidence if isinstance(e.email, DKIMSignature))
    assert signature.verified is False
    assert signature.public_key.bits == 2048
    assert any(f.dkim and f.dkim.verdict == "fail" for f in scan.findings)
    assert "Two local" not in result.output


def test_wire_response_and_message_order(tmp_path: Path) -> None:
    """The first signature lacks a matching key. The second must still verify."""
    path = tmp_path / "key.wire"
    path.write_bytes(dns.message.from_text(_KEY.read_text()).to_wire())
    raw = _MESSAGE.read_bytes()
    first = raw.split(b"\r\nFrom:")[0]
    other = first.replace(b"s=delivery", b"s=another").replace(b"b=fHHT", b"b=dHHT")
    message = tmp_path / "multi.eml"
    message.write_bytes(other + b"\r\n" + raw)
    scan = import_email(None, message, key_file=path)
    statuses = {
        e.email.selector: e.email.verdict
        for e in scan.evidence
        if isinstance(e.email, DKIMSignature)
    }
    assert statuses == {"delivery": "pass", "another": "unchecked"}
    assert scan.coverage[0].state.value == "partial"


@pytest.mark.parametrize("key", [False, True])
def test_cbom_requires_observed_key(key: bool) -> None:
    args = ["--email", str(_MESSAGE), "--format", "cbom"]
    if key:
        args.extend(["--dkim-key", str(_KEY)])
    run = CliRunner().invoke(app, args)
    assert run.exit_code == 0, run.stderr
    bom = json.loads(run.stdout)
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    fingerprint = json.loads(_RECEIPT.read_bytes())["local"]["dkim"]["public_key"]["spki_sha256"]
    assert (fingerprint in run.stdout) is key


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("delivery.", "wrong."),
        ("flags QR", "flags QR TC"),
        ("v=DKIM1;", "v=DKIM1; t=y;"),
        ("k=rsa", "k=unsupported"),
        ("k=rsa", "k=rsa; k=rsa"),
        ("p=MIIB", "p=!private!"),
        ("p=MIIB", "p=AAAA"),
        ("p=MIIB", "h=sha1; p=MIIB"),
        ("p=MIIB", "s=tlsrpt; p=MIIB"),
    ],
)
def test_unusable_key_cannot_claim_verification(tmp_path: Path, old: str, new: str) -> None:
    key = tmp_path / "private.txt"
    key.write_text(_KEY.read_text().replace(old, new))
    run = CliRunner().invoke(app, ["--email", str(_MESSAGE), "--dkim-key", str(key), "-vvv"])
    assert run.exit_code == 4, run.output[:150]
    assert not run.stdout
    assert "private" not in run.stderr
    assert "MIIB" not in run.stderr


def test_no_fallback_to_other_keys() -> None:
    with pytest.raises(TargetParseError, match="different key"):
        read_key(_KEY).lookup(b"other._domainkey.qureddy.test.", timeout=1)


def test_saved_report_cannot_be_reverified() -> None:
    run = CliRunner().invoke(app, ["--email", str(_RECEIPT), "--dkim-key", str(_KEY)])
    assert run.exit_code == 4
    assert not run.stdout


@pytest.mark.parametrize("bundle", [False, True])
def test_key_cannot_be_replaced(tmp_path: Path, bundle: bool) -> None:
    key = tmp_path / "scan.json"
    key.write_bytes(_KEY.read_bytes())
    args = ["--email", str(_MESSAGE), "--dkim-key", str(key)]
    output = ["--output-dir", str(tmp_path)] if bundle else ["-o", str(key)]
    run = CliRunner().invoke(app, [*args, *output])
    assert run.exit_code == 4
    assert key.read_bytes() == _KEY.read_bytes()


def test_saved_verifier_name_cannot_claim_local_check(tmp_path: Path) -> None:
    """Only a successful call into the offline verifier owns the local source label."""
    receipt = json.loads(_RECEIPT.read_bytes())
    receipt["local"]["dkim"]["verifier"] = "dkimpy-offline"
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(receipt))
    for fmt in ("json", "rich4", "cbom"):
        run = CliRunner().invoke(app, ["--email", str(path), "--format", fmt])
        assert run.exit_code == 0, run.stderr
        assert "Imported DKIM verifier receipt" in run.stdout
        assert "Supplied key check passed" not in run.stdout
        assert "Checked against supplied DKIM key" not in run.stdout


@pytest.mark.usefixtures("redirected_stdin")
def test_sarif_redirect_requires_message(tmp_path: Path) -> None:
    """Empty redirected input must not silently produce a domain policy report."""
    report = tmp_path / "email.sarif"
    args = ["scan", "email", "qureddy.test", "--format", "sarif", "-o", str(report)]
    runner = CliRunner()
    with patch("socket.socket", side_effect=AssertionError("network access")):
        empty = runner.invoke(app, args, input=b"")
        assert empty.exit_code == 4
        assert not report.exists()
        run = runner.invoke(app, [*args, "--dkim-key", str(_KEY)], input=_MESSAGE.read_bytes())
    assert run.exit_code == 0, run.stderr
    assert not run.stdout
    (entry,) = json.loads(report.read_bytes())["runs"]
    assert entry["properties"]["qureddy:assessment"]["quscore_scope"] == "message"
    assert any(item["ruleId"] == "email.dkim.signature" for item in entry["results"])
