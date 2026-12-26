# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DKIM receipt → CLI import → exact body length in signature evidence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email import DKIMSignature
from qureddy.core.models import ScanResult

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


def _receipt_args(tmp_path: Path, limit: int | None) -> list[str]:
    receipt = json.loads(_RECEIPT.read_bytes())
    receipt["local"]["dkim"]["body_length_limit"] = limit
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return ["scan", "email", str(path), "--format", "json"]


@pytest.mark.parametrize("flag", [False, True])
def test_reject_boolean_body_length(tmp_path: Path, *, flag: bool) -> None:
    """A JSON flag cannot establish the number of canonicalized bytes covered."""
    run = CliRunner().invoke(app, _receipt_args(tmp_path, flag))
    assert run.exit_code == 4
    assert not run.stdout
    assert "invalid mail domain or email receipt" in run.stderr


@pytest.mark.parametrize("limit", [0, 1, 128, None])
def test_saved_dkim_body_length(tmp_path: Path, limit: int | None) -> None:
    """Preserve zero bytes, positive lengths and the absence of a limit."""
    run = CliRunner().invoke(app, _receipt_args(tmp_path, limit))
    assert run.exit_code == 0, run.stderr
    scan = ScanResult.model_validate_json(run.stdout)
    (sig,) = [item.email for item in scan.evidence if isinstance(item.email, DKIMSignature)]
    assert sig.body_length_limit == limit
