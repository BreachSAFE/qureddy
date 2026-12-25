# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Malformed original file → scoped finding with no invented authentication credit."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qureddy.cli import app

_FROM = b"From: test@sender.test\r\n"
_END = b"\r\nPrivate body\r\n"
_BROKEN = b"DKIM-Signature: v=1; a=INVALID; s=one; d=sender.test; bh=!!!; b=!!!; h=from\r\n"


def _scan(tmp_path: Path, data: bytes) -> dict[str, Any]:
    path = tmp_path / "original.eml"
    path.write_bytes(data)
    cli = CliRunner().invoke(app, ["scan", "email", str(path), "--offline", "--format", "json"])
    assert cli.exit_code == 0, cli.output
    assert path.read_bytes() == data
    assert "Private" not in cli.output
    report = json.loads(cli.stdout)
    assert isinstance(report, dict)
    return report


@pytest.mark.parametrize(
    ("data", "issue"),
    [
        (b"Body only, no headers", "missing_from"),
        (_FROM + b"Subject: Private\x00test\r\n" + _END, "nul_header"),
        (b"From: test\x00@sender.test\r\n" + _END, "nul_header"),
        (_FROM + _BROKEN + _END, "malformed_dkim"),
    ],
)
def test_incomplete_message_gets_finding_without_grade(
    tmp_path: Path, data: bytes, issue: str
) -> None:
    report = _scan(tmp_path, data)
    context = report["evidence"][0]["email"]
    assert context["message_sha256"] == hashlib.sha256(data).hexdigest()
    assert context["dkim_examination"] == "unexamined"
    assert issue in context["format_issues"]
    assert report["summary"]["quscore"]["score"] is None
    assert report["summary"]["quscore"]["scope"] == "message"
    assert not any(x["rule_id"] == "email.dkim.unsigned" for x in report["findings"])
    assert any(x["finding_type"] == "email.format." + issue for x in report["findings"])


def test_missing_author_is_a_message_not_a_domain(tmp_path: Path) -> None:
    report = _scan(tmp_path, b"Just a body")
    assert report["assets"][0]["asset_type"] == "email.message"
    context = report["evidence"][0]["email"]
    assert report["target"]["locator"] == f"email:message:{context['run_id']}"
    assert context["run_id"] == context["message_sha256"][:32]
    assert report["evidence"][0]["email"]["author_domain"] is None


@pytest.mark.parametrize(
    ("field", "issue"),
    [
        (b"Subject: " + b"x" * 990, "long_header"),
        (
            b"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64",
            "binary_body",
        ),
    ],
)
def test_file_format_observations(tmp_path: Path, field: bytes, issue: str) -> None:
    report = _scan(tmp_path, _FROM + field + b"\r\n\r\nSGVsbG8=\r\n")
    assert any(r["finding_type"] == f"email.format.{issue}" for r in report["findings"])


def test_missing_author_cannot_satisfy_domain_binding(tmp_path: Path) -> None:
    path = tmp_path / "original.eml"
    path.write_bytes(b"Not a message")
    run = CliRunner().invoke(app, ["scan", "email", "sender.test", str(path), "--format", "json"])
    assert run.exit_code == 4
    assert not run.stdout


@pytest.mark.parametrize("source", ["original.eml", "original", "-"])
def test_malformed_first_header_preserves_second_verification_index(
    tmp_path: Path, source: str
) -> None:
    fixtures = Path(__file__).parent / "fixtures/email"
    original = _BROKEN + (fixtures / "delivery.eml").read_bytes()
    key = fixtures / "delivery-key.txt"
    options = ["--offline", "--dkim-key", str(key), "--format", "json"]
    if source == "-":
        run = CliRunner().invoke(app, ["scan", "email", "-", *options], input=original)
    else:
        path = tmp_path / source
        path.write_bytes(original)
        run = CliRunner().invoke(app, ["scan", "email", str(path), *options])
        assert path.read_bytes() == original
    assert run.exit_code == 0, run.output
    report = json.loads(run.stdout)
    assert report["summary"]["quscore"]["dkim"] == ["pass"]
    assert "email.format.malformed_dkim" in {r["finding_type"] for r in report["findings"]}


@pytest.mark.parametrize(
    "raw", [_BROKEN + _END, _FROM * 2 + _END, _FROM + b"Subject: x\x00" + _END]
)
def test_reporting_signature_issues_still_requires_a_usable_author_on_stdin(raw: bytes) -> None:
    run = CliRunner().invoke(app, ["scan", "email", "-", "--offline"], input=raw)
    assert run.exit_code == 4
    assert not run.stdout


def test_receipt_cannot_invent_original_header_observations(tmp_path: Path) -> None:
    payload = json.loads((Path(__file__).parent / "fixtures/email/delivery.json").read_bytes())
    payload["local"]["format_issues"] = ["long_header"]
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(payload))
    run = CliRunner().invoke(app, ["scan", "email", str(path), "--offline", "--format", "json"])
    assert run.exit_code == 4
    assert not run.stdout
