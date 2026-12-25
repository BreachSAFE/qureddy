# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Exercise both command spellings through the shared, offline import boundary."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from qureddy.cli import app

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"
_MAIL = b"From: confidential@qureddy.test\r\nSubject: private\r\n\r\nbody\xff\n"


@pytest.mark.parametrize("command", [["--email"], ["scan", "email"]])
@pytest.mark.parametrize("suffix", [".EML", ".eml", ".json", ""])
def test_direct_file(tmp_path: Path, command: list[str], suffix: str) -> None:
    path = tmp_path / f"private file{suffix}"
    message = suffix.lower() == ".eml"
    path.write_bytes(_MAIL if message else _RECEIPT.read_bytes())
    result = CliRunner().invoke(app, [*command, str(path), "--format", "json"])
    assert result.exit_code == 0, result.stderr
    scan = json.loads(result.stdout)
    assert scan["target"]["original_input"] == "qureddy.test"
    assert scan["target"]["port"] is None
    assert ("Unsigned message" in result.stdout) is message
    assert ("tls.negotiation" in result.stdout) is (not message)
    assert "confidential" not in result.output
    assert "private" not in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["-"],
        ["qureddy.test"],
        ["qureddy.test", "-"],
        ["qureddy.test", "--evidence", "-"],
        ["private+tag@qureddy.test"],
    ],
)
def test_raw_stdin(args: list[str]) -> None:
    result = CliRunner().invoke(app, ["--email", *args, "--format", "json"], input=_MAIL)
    assert result.exit_code == 0, result.stderr
    assert "private" not in result.output
    assert "confidential" not in result.output
    assert json.loads(result.stdout)["target"]["host"] == "qureddy.test"


@pytest.mark.parametrize("option", [[], ["--evidence"]])
def test_domain_binding(tmp_path: Path, option: list[str]) -> None:
    path = tmp_path / "mail.saved"
    path.write_bytes(_MAIL)
    for domain in ("qureddy.test", "private@qureddy.test"):
        args = ["scan", "email", domain, *option, str(path), "--format", "rich4", "-vvv"]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.stderr
        assert "Unsigned message" in result.stdout
        assert "private" not in result.output


@pytest.mark.parametrize(
    ("args", "data"),
    [
        (["qureddy.test"], b""),
        (["smtp.qureddy.test:587"], _MAIL),
        (["unrelated.test"], _MAIL),
        (["private@unrelated.test"], _MAIL),
        (["-"], _RECEIPT.read_bytes()),
        (["-"], _MAIL.ljust(4194305)),
        (["-"], b"From: confidential@\r\n\r\n"),
        (["qureddy.test", "-", "--evidence", "-"], _MAIL),
        (["missing.eml"], _MAIL),
    ],
)
def test_invalid_inputs_stay_private(args: list[str], data: bytes, tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    out.write_bytes(b"previous")
    result = CliRunner().invoke(app, ["--email", *args, "-o", str(out), "-vvv"], input=data)
    assert result.exit_code == 4
    assert not result.stdout
    assert "confidential" not in result.stderr
    assert "private" not in result.stderr
    assert out.read_bytes() == b"previous"


def test_receipt_cannot_pose_as_raw_message(tmp_path: Path) -> None:
    fake = tmp_path / "message.eml"
    fake.write_bytes(_RECEIPT.read_bytes())
    result = CliRunner().invoke(app, ["--email", str(fake)])
    assert result.exit_code == 4
    assert not result.stdout


@pytest.mark.parametrize("bundle", [True, False])
def test_redirected_input_protected(tmp_path: Path, bundle: bool) -> None:
    original = tmp_path / "scan.json"
    original.write_bytes(_MAIL)
    args = ["--output-dir", str(tmp_path)] if bundle else ["-o", str(original)]
    with patch("qureddy.cli.email._stdin_identity", return_value=original.stat()):
        result = CliRunner().invoke(app, ["--email", "-", *args], input=_MAIL)
    assert result.exit_code == 4
    assert original.read_bytes() == _MAIL
    assert list(tmp_path.iterdir()) == [original]
