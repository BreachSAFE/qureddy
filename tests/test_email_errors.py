# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Regression tests for saved mail receipts and transactional output."""

from __future__ import annotations

import errno
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.errors import CbomError

_SAMPLE = Path(__file__).parent / "fixtures/email/delivery.json"
_ARGS = ["scan", "email", "qureddy.test", "--evidence"]


@pytest.mark.parametrize("expiry", ["2020-01-01T00:00:00Z", "2026-01-01T01:00:00+01:00"])
def test_impossible_signature_lifetime(tmp_path: Path, expiry: str) -> None:
    """RFC 6376 section 3.5 requires x to follow t even with different UTC offsets."""
    data = json.loads(_SAMPLE.read_bytes())
    data["local"]["dkim"].update(signed_at="2026-01-01T00:00:00Z", expires_at=expiry)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data))
    result = CliRunner().invoke(app, [*_ARGS, str(path)])
    assert result.exit_code == 4
    assert not result.stdout
    assert expiry not in result.stderr


def test_only_delivery(tmp_path: Path) -> None:
    """No Google account or dummy Postmaster object is needed for a signed message."""
    data = json.loads(_SAMPLE.read_bytes())
    del data["postmaster"]
    data["local"]["dkim"]["verified"] = False
    path = tmp_path / "record with spaces.json"
    path.write_text(json.dumps(data))
    out = tmp_path / "report with spaces.json"
    result = CliRunner().invoke(app, [*_ARGS, str(path), "--format", "json", "-o", str(out)])
    assert result.exit_code == 0
    assert not result.output
    scan = json.loads(out.read_bytes())
    states = {c["scope"]: c["state"] for c in scan["coverage"]}
    assert states["Saved delivery"] == states["SMTP session"] == "complete"
    assert states["Compliance"] == states["Daily rates"] == "not_run"
    assert any("failed verification" in f["description"] for f in scan["findings"])


def test_directory_output_keeps_the_delivery_grade(tmp_path: Path) -> None:
    """Existing directories receive only the selected report."""
    result = CliRunner().invoke(app, [*_ARGS, str(_SAMPLE), "-o", str(tmp_path)])
    assert result.exit_code == 0
    (report,) = tmp_path.iterdir()
    assert report.name == "scan.rich.txt"
    assert "725 (B) · Email delivery" in report.read_text(encoding="utf-8")


def test_reject_directory_in_place_of_report(tmp_path: Path) -> None:
    """A directory in the selected report's place is an invalid destination."""
    blocked = tmp_path / "scan.rich.txt"
    blocked.mkdir()
    result = CliRunner().invoke(app, [*_ARGS, str(_SAMPLE), "-o", str(tmp_path)])
    assert result.exit_code == 4
    assert "expected regular file" in result.stderr
    assert not result.stdout
    assert list(tmp_path.iterdir()) == [blocked]
    assert blocked.is_dir()
    assert not list(blocked.iterdir())


@pytest.mark.parametrize("method", ["hardlink_to", "symlink_to"])
def test_input_alias(tmp_path: Path, method: str) -> None:
    """A different directory entry must never replace the original receipt."""
    source = tmp_path / "original"
    source.write_bytes(_SAMPLE.read_bytes())
    link = tmp_path / "alias"
    getattr(link, method)(source)
    result = CliRunner().invoke(app, [*_ARGS, str(source), "-o", str(link)])
    assert result.exit_code == 4
    assert source.samefile(link)
    assert link.read_bytes() == _SAMPLE.read_bytes()


@pytest.mark.parametrize(
    ("where", "error"),
    [
        ("qureddy.cli._render._render", CbomError("render failed")),
        ("tempfile.mkstemp", OSError(errno.ENOSPC, "no space")),
        ("pathlib.Path.replace", PermissionError(errno.EACCES, "permission denied")),
    ],
)
def test_failure_preserves_output(tmp_path: Path, where: str, error: Exception) -> None:
    """A failed renderer or failed commit must leave the old file intact."""
    out = tmp_path / "report"
    out.write_bytes(b"prior")
    with patch(where, side_effect=error):
        result = CliRunner().invoke(app, [*_ARGS, str(_SAMPLE), "--format", "cbom", "-o", str(out)])
    assert result.exit_code == 70
    assert not result.stdout
    assert out.read_bytes() == b"prior"
    assert list(tmp_path.iterdir()) == [out]


@pytest.mark.parametrize(("size", "code"), [(4194304, 0), (4194305, 4)])
def test_input_limit(tmp_path: Path, size: int, code: int) -> None:
    """The receipt limit is inclusive and measured in bytes."""
    path = tmp_path / "large"
    path.write_bytes(_SAMPLE.read_bytes().ljust(size))
    assert CliRunner().invoke(app, [*_ARGS, str(path)]).exit_code == code
