# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Configured receipts and saved public keys → one-command analysis without network access."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app

_DATA = Path(__file__).parent / "fixtures" / "email"
_MESSAGE = _DATA / "delivery.eml"


@pytest.fixture
def configured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("QUREDDY_EMAIL_DIR", str(tmp_path))
    (tmp_path / "keys").mkdir()
    key = tmp_path / "keys/delivery._domainkey.qureddy.test.txt"
    shutil.copyfile(_DATA / "delivery-key.txt", key)
    return tmp_path


@pytest.mark.parametrize("suffix", ["json", "eml"])
def test_domain_selects_one_saved_source(configured: Path, suffix: str) -> None:
    shutil.copyfile(_DATA / f"delivery.{suffix}", configured / f"qureddy.test.{suffix}")
    result = CliRunner().invoke(app, ["--email", "QuReddy.Test.", "--format", "json"], input=None)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["summary"]["quscore"]["score"] == (
        725 if suffix == "json" else 606
    )


def test_foreign_profile_never_substitutes_author(configured: Path) -> None:
    shutil.copyfile(_MESSAGE, configured / "gmail.com.eml")
    result = CliRunner().invoke(app, ["scan", "email", "gmail.com"])
    assert result.exit_code == 4
    assert "domain mismatch" in result.stderr


@pytest.mark.parametrize("offline", [False, True])
def test_message_uses_only_configured_public_keys(configured: Path, offline: bool) -> None:
    options = ["--offline"] if offline else []
    result = CliRunner().invoke(app, ["scan", "email", str(_MESSAGE), "--format", "json", *options])
    assert result.exit_code == 0, result.output
    score = json.loads(result.stdout)["summary"]["quscore"]
    assert score["dkim"] == (["unchecked"] if offline else ["pass"])


def test_no_implicit_fallback_for_mismatched_stdin(configured: Path) -> None:
    shutil.copyfile(_MESSAGE, configured / "qureddy.test.eml")
    mail = b"From: private@wrong.test\r\n\r\n"
    result = CliRunner().invoke(app, ["--email", "qureddy.test"], input=mail)
    assert result.exit_code == 4
    assert "domain mismatch" in result.stderr


def test_explicit_empty_stdin_never_uses_profile(configured: Path) -> None:
    shutil.copyfile(_MESSAGE, configured / "qureddy.test.eml")
    result = CliRunner().invoke(app, ["--email", "qureddy.test", "-"], input=b"")
    assert result.exit_code == 4


def test_ambiguous_profile_preserves_previous_report(configured: Path) -> None:
    for suffix in ("eml", "json"):
        shutil.copyfile(_DATA / f"delivery.{suffix}", configured / f"qureddy.test.{suffix}")
    report = configured / "out"
    report.write_bytes(b"previous")
    result = CliRunner().invoke(app, ["--email", "qureddy.test", "-o", str(report)])
    assert result.exit_code == 4
    assert "multiple" in result.stderr
    assert report.read_bytes() == b"previous"


def test_automatic_key_is_also_a_protected_input(configured: Path) -> None:
    key = next((configured / "keys").iterdir())
    original = key.read_bytes()
    result = CliRunner().invoke(app, ["--email", str(_MESSAGE), "-o", str(key)])
    assert result.exit_code == 4
    assert key.read_bytes() == original


def test_symlink_cannot_redirect_configured_source(configured: Path) -> None:
    (configured / "qureddy.test.eml").symlink_to(_MESSAGE.resolve())
    result = CliRunner().invoke(app, ["--email", "qureddy.test"])
    assert result.exit_code == 4
    assert "outside" in result.stderr


@pytest.mark.parametrize("keys", [True, False])
def test_arc_explicit_profile(configured: Path, keys: bool) -> None:
    if keys:
        shutil.copyfile(_DATA / "arc-key.txt", configured / "keys/arc._domainkey.qureddy.test.txt")
    result = CliRunner().invoke(app, ["scan", "email", str(_DATA / "arc.eml"), "--format", "json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    observation = report["evidence"][0]["email"]["arc"]
    assert observation["sets"] == 2
    assert observation["verification"] == ("pass" if keys else "unchecked")
    assert any(row["rule_id"] == "email.arc" for row in report["findings"])
    assert report["summary"]["quscore"]["dkim"] == ["unsigned"]


def test_smime_declaration_without_crypto_credit(configured: Path) -> None:
    mail = (
        b"From: sender@qureddy.test\r\nContent-Type: application/pkcs7-mime; "
        b"smime-type=enveloped-data\r\n\r\n"
    )
    result = CliRunner().invoke(app, ["--email", "-", "--format", "json"], input=mail)
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["evidence"][0]["email"]["content_protection"] == "smime_encrypted"
    assert any(row["rule_id"] == "email.mime" for row in report["findings"])
    assert report["summary"]["quscore"]["signature_points"] in (None, 0)
