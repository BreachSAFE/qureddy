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
from qureddy.output.nuclei_jsonl import NucleiEvent
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score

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
def test_rsa_policy(tmp_path: Path, bits: int, policy: str, severity: str, verified: bool) -> None:
    raw = json.loads(_RECEIPT.read_bytes())
    sig = raw["local"]["dkim"]
    sig["verified"] = verified
    sig["public_key"]["bits"] = bits
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(raw))
    result = import_email("qureddy.test", path)
    scan = ScanResult.model_validate_json(result.model_dump_json())
    finding = next(f for f in scan.findings if f.dkim)
    assert finding.dkim
    assert finding.dkim.policy == policy
    assert "RFC 8301 §3.2" in finding.description
    assert "RFC 8463" not in finding.description
    # A failed verifier check must remain visible even with an acceptable RSA key.
    expected = "medium" if not verified and severity == "info" else severity
    assert finding.severity.value == expected
    assert scan.summary.highest_severity == finding.severity
    assert_email_score(scan, "delivery", "graded")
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


@pytest.mark.parametrize("change", ["selector", "key", "delivery"])
def test_dkim_finding_scope(tmp_path: Path, change: str) -> None:
    """Rotate keys independently of the asset, without a new ticket for each delivery."""
    raw = json.loads(_RECEIPT.read_bytes())
    sig = raw["local"]["dkim"]
    if change == "key":
        sig["public_key"]["spki_sha256"] = "1" * 64
    elif change == "selector":
        sig["selector"] = "new"
        sig["public_key"]["owner"] = "new._domainkey.qureddy.test"
    else:
        sig["message_sha256"] = "b" * 64
        sig["signature_sha256"] = "c" * 64
    path = tmp_path / "next.json"
    path.write_text(json.dumps(raw))
    before, after = (_dkim_event(p) for p in (_RECEIPT, path))
    assert before.meta is not None
    assert after.meta is not None
    assert before.meta["qureddy:asset_id"] == after.meta["qureddy:asset_id"]
    assert before.meta["qureddy:evidence_ids"] != after.meta["qureddy:evidence_ids"]
    assert (before.template_id == after.template_id) == (change == "delivery")
    assert before.template_id.endswith(before.meta["qureddy:finding_hash"])


def _dkim_event(path: Path) -> NucleiEvent:
    args = ["scan", "email", "qureddy.test", "--evidence", str(path), "--format", "nuclei"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    events = (NucleiEvent.model_validate_json(line) for line in result.stdout.splitlines())
    return next(e for e in events if e.meta and "qureddy:dkim" in e.meta)
