# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Rendered help and input routing should agree before any collection starts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import get_args
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email_score import EmailScope
from qureddy.core.models import OutputFormat

_FIXTURES = Path(__file__).parent / "fixtures/email"


def _help(*args: str) -> str:
    result = CliRunner().invoke(app, [*args, "--help"])
    assert result.exit_code == 0, result.output
    return " ".join(result.stdout.split())


def test_email_help_is_reachable_from_both_parent_commands() -> None:
    assert "qureddy scan email --help" in _help()
    assert "qureddy scan email <domain>" in _help("scan")
    assert _help("--email") == _help("scan", "email")


def test_email_help_explains_current_grades_and_collection() -> None:
    text = _help("scan", "email")
    assert "grades only the saved" not in text
    for scope in get_args(EmailScope):
        assert f"{scope} " in text.split("QUSCORE:")[1].split("OUTPUT:")[0]
    for topic in ("provisional", "insufficient", "policy_score", "BIMI", "QUREDDY_EMAIL_INBOX"):
        assert topic in text
    for fmt in OutputFormat:
        assert fmt.value in text
    assert "SARIF" in text
    assert "OCSF" in text
    assert "--output-dir" in text
    assert "manifest.json" in text


@pytest.mark.parametrize(
    ("name", "scope", "points"),
    [("qureddy.test", "policy", 799), ("sender.test", "provider", 400)],
)
def test_documented_sample_profiles(
    name: str, scope: str, points: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("QUREDDY_EMAIL_DIR", str(_FIXTURES / "profiles"))
    result = CliRunner().invoke(app, ["scan", "email", name, "--format", "json"])
    assert result.exit_code == 0, result.output
    score = json.loads(result.stdout)["summary"]["quscore"]
    assert (score["scope"], score["score"]) == (scope, points)


@pytest.mark.parametrize("extra", [[], ["--inbox", "http://127.0.0.1:8025"]])
def test_output_conflicts_stop_before_collection(tmp_path: Path, extra: list[str]) -> None:
    dest = tmp_path / "out"
    args = ["scan", "email", "qureddy.test", *extra, "-o", str(dest), "--output-dir", str(dest)]
    with (
        patch("qureddy.cli.email.check_publisher") as publisher,
        patch("qureddy.cli.email.check_inbox") as inbox,
    ):
        result = CliRunner().invoke(
            app, args, env={"QUREDDY_EMAIL_DIR": "", "QUREDDY_EMAIL_INBOX": ""}
        )
    assert result.exit_code == 4
    assert "--output and --output-dir" in result.output
    publisher.assert_not_called()
    inbox.assert_not_called()
    assert not dest.exists()
