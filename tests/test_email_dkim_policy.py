# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A recorded success and the current DKIM policy can disagree."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


@pytest.mark.parametrize(
    ("bits", "policy", "severity"),
    [
        (512, "prohibited", "high"),
        (1023, "prohibited", "high"),
        (1024, "below_recommendation", "medium"),
        (2047, "below_recommendation", "medium"),
        (2048, "no_conflict", "info"),
        (4096, "no_conflict", "info"),
    ],
)
@pytest.mark.parametrize("verified", [True, False])
def test_rsa_policy(
    tmp_path: Path, bits: int, policy: str, severity: str, verified: bool
) -> None:
    raw = json.loads(_RECEIPT.read_bytes())
    sig = raw["local"]["dkim"]
    sig["verified"] = verified
    sig["public_key"]["bits"] = bits
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    result = import_email("qureddy.test", path)
    scan = ScanResult.model_validate_json(result.model_dump_json())
    finding = next(f for f in scan.findings if f.dkim)
    assert finding.dkim and finding.dkim.policy == policy
    assert finding.severity.value == severity
    assert scan.summary.highest_severity == finding.severity
    assert scan.summary.quscore is None
    assert ("reported success" in finding.description) == verified


@pytest.mark.parametrize("fmt", ["rich4", "json", "jsonl", "csv", "nuclei", "cbom"])
def test_prohibited_method_and_size(tmp_path: Path, fmt: str) -> None:
    """The original verdict and both independent reasons survive each projection."""
    raw = json.loads(_RECEIPT.read_bytes())
    sig = raw["local"]["dkim"]
    sig["signature_algorithm"] = "rsa-sha1"
    sig["public_key"]["bits"] = 512
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(raw))
    args = ["scan", "email", "qureddy.test", "--evidence", str(path), "--format", fmt]
    result = CliRunner().invoke(app, args, terminal_width=180)
    assert result.exit_code == 0, result.output
    text = " ".join(result.stdout.lower().split())
    assert "reported success" in text
    assert "prohibits rsa-sha1" in text
    assert "below 1024" in text
