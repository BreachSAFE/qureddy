# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Email CLI parity, evidence binding and domain-level Google rate contracts."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email import DailyRate, PostmasterReport
from qureddy.output.csv_prisma import PRISMA_COLUMNS
from tests.conformance.harness import official_errors, semantic_errors

_SAMPLE = Path(__file__).parent / "fixtures/email/delivery.json"
_ARGS = ["scan", "email", "qureddy.test", "--evidence"]


def test_shared_csv_and_bundle(tmp_path: Path) -> None:
    """Check column order, empty ports, correlations and the complete manifest."""
    args = [*_ARGS, str(_SAMPLE)]
    runner = CliRunner()
    result = runner.invoke(app, [*args, "--format", "csv"])
    assert result.exit_code == 0, result.output
    assert not result.stderr
    rows = list(csv.DictReader(io.StringIO(result.stdout)))
    assert tuple(rows[0]) == tuple(PRISMA_COLUMNS)
    assert len(rows[0]) == 140
    assert len(rows) == 2
    assert all(row["Policy Type"] == "Email" for row in rows)
    assert all(row["target_port"] == "" for row in rows)
    assert {row["rule_id"] for row in rows} == {"email.dkim.signature", "email.smtp.session"}
    output = tmp_path / "mail report"
    run = runner.invoke(app, [*args, "--output-dir", str(output)])
    assert run.exit_code == 0, run.output
    assert not run.stdout
    scan = json.loads((output / "scan.json").read_bytes())
    bundled = list(csv.DictReader(io.StringIO((output / "findings.csv").read_text())))
    assert {row["scan_id"] for row in bundled} == {scan["scan"]["scan_id"]}
    assert {row["finding_hash"] for row in bundled} == {row["finding_hash"] for row in rows}
    manifest = json.loads((output / "manifest.json").read_bytes())
    assert manifest["status"] == "complete"
    names = {item["name"] for item in manifest["artifacts"]}
    assert names == {
        "scan.json",
        "findings.csv",
        "scan.cdx.json",
        "scan.jsonl",
        "scan.rich.txt",
        "scan.md",
        "cbom.md",
    }
    for artifact in manifest["artifacts"]:
        assert (
            hashlib.sha256((output / artifact["name"]).read_bytes()).hexdigest()
            == artifact["sha256"]
        )


def test_input_inside_bundle(tmp_path: Path) -> None:
    """Refuse an output bundle that would overwrite its own evidence."""
    source = tmp_path / "scan.json"
    source.write_bytes(_SAMPLE.read_bytes())
    result = CliRunner().invoke(app, [*_ARGS, str(source), "--output-dir", str(tmp_path)])
    assert result.exit_code == 4
    assert source.read_bytes() == _SAMPLE.read_bytes()
    assert list(tmp_path.iterdir()) == [source]


def test_email_help() -> None:
    """Show the input contract, output formats, examples and exit codes."""
    result = CliRunner().invoke(app, ["scan", "email", "--help"])
    assert result.exit_code == 0
    for text in ("EXAMPLES", "EXIT CODES", "--output-dir", "csv", "--evidence", "4 MiB"):
        assert text in result.stdout


@pytest.mark.parametrize(
    ("method", "algorithm", "bits", "expected"),
    [
        ("ed25519-sha256", "Ed25519", 256, 0),
        ("ed25519-sha256", "RSA", 2048, 4),
        ("ed25519-sha256", "Ed25519", 255, 4),
        ("rsa-sha256", "Ed25519", 256, 4),
        ("rsa-sha1", "RSA", 2048, 0),
        ("unknown-sha256", "RSA", 2048, 4),
    ],
)
def test_imported_methods(
    tmp_path: Path, method: str, algorithm: str, bits: int, expected: int
) -> None:
    """Vary the captured verifier statement to test import, never sign a message."""
    data = json.loads(_SAMPLE.read_bytes())
    sig = data["local"]["dkim"]
    sig["signature_algorithm"] = method
    sig["public_key"].update(algorithm=algorithm, bits=bits)
    path = tmp_path / "variant.json"
    path.write_text(json.dumps(data))
    args = [*_ARGS, str(path), "--format"]
    result = CliRunner().invoke(app, [*args, "json"])
    assert result.exit_code == expected, result.output
    if expected:
        assert not result.stdout
        return
    record = json.loads(result.stdout)
    finding = next(f for f in record["findings"] if f["rule_id"] == "email.dkim.signature")
    assert finding["algorithm"] == method
    if method == "rsa-sha1":
        assert "RFC 8301" in finding["description"]
    else:
        assert finding["classical_security_level"] == 128
    exported = CliRunner().invoke(app, [*args, "cbom"])
    assert exported.exit_code == 0, exported.output
    bom = json.loads(exported.stdout)
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    assert method in {a["name"] for a in bom["components"]}
    assert any(a["name"].startswith(f"{algorithm}-{bits} DKIM") for a in bom["components"])


@pytest.mark.parametrize(
    ("metric", "expression"),
    [
        ("AUTH_SUCCESS_RATE", 'auth_type = "dkim"'),
        ("TLS_ENCRYPTION_RATE", 'traffic_direction="inbound"'),
        ("SPAM_RATE", ""),
        ("DELIVERY_ERROR_RATE", ""),
        ("DELIVERY_ERROR_RATE", 'error_type = "reject"'),
        (
            "DELIVERY_ERROR_RATE",
            'error_type="temp_fail" AND error_reason="anomalous_traffic_pattern"',
        ),
    ],
)
def test_google_rates(metric: str, expression: str) -> None:
    """Google returns fractions, including valid zero values."""
    rate = DailyRate.model_validate(
        {"kind": metric, "filter": expression, "day": "2026-12-23", "rate": 0.0}
    )
    assert rate.rate == 0


@pytest.mark.parametrize(
    ("metric", "expression"),
    [
        ("AUTH_SUCCESS_RATE", 'traffic_direction="inbound"'),
        ("TLS_ENCRYPTION_RATE", 'auth_type="spf"'),
        ("DELIVERY_ERROR_RATE", 'error_type="temp_fail" AND error_reason="bad_attachment"'),
        ("DELIVERY_ERROR_RATE", 'error_reason="other"'),
        ("SPAM_RATE", 'auth_type="dmarc"'),
        ("SPAM_RATE", " "),
        ("AUTH_SUCCESS_RATE", 'auth_type\n="spf"'),
    ],
)
def test_reject_mismatched_rate_filters(metric: str, expression: str) -> None:
    """Only allow the filter family belonging to the saved metric."""
    with pytest.raises(ValidationError):
        DailyRate.model_validate(
            {"kind": metric, "filter": expression, "day": "2026-12-23", "rate": 0.1}
        )


def test_duplicate_metric() -> None:
    """An equivalent filter on a second row must not double count a daily rate."""
    row = {
        "kind": "AUTH_SUCCESS_RATE",
        "filter": 'auth_type="dkim"',
        "day": "2026-12-23",
        "rate": 0.5,
    }
    with pytest.raises(ValidationError):
        PostmasterReport.model_validate(
            {"domain": "qureddy.test", "daily": [row, dict(row, filter='auth_type = "dkim"')]}
        )


@pytest.mark.parametrize("exc", [OSError("private-marker"), ValueError("private-marker")])
def test_input_errors_stay_private(exc: Exception) -> None:
    """Both I/O and validation exceptions must return usage without printing input."""
    with patch("qureddy.cli.email.import_email", side_effect=exc):
        result = CliRunner().invoke(app, [*_ARGS, str(_SAMPLE), "--format", "json"])
    assert result.exit_code == 4
    assert not result.stdout
    assert "private-marker" not in result.stderr


@pytest.mark.parametrize("fmt", ["pdf", "html"])
def test_missing_converter_preserves_report(tmp_path: Path, fmt: str) -> None:
    """A missing optional dependency must not replace a valid previous report."""
    out = tmp_path / f"mail.{fmt}"
    out.write_bytes(b"previous")
    with patch("qureddy.cli._render.shutil.which", return_value=None):
        result = CliRunner().invoke(app, [*_ARGS, str(_SAMPLE), "--format", fmt, "-o", str(out)])
    assert result.exit_code == 3
    assert "breachsafe-pdf" in result.stderr
    assert not result.stdout
    assert out.read_bytes() == b"previous"


@pytest.mark.parametrize("fmt", ["pdf", "html"])
def test_malformed_converter_response(tmp_path: Path, fmt: str) -> None:
    """Simulate a successful process that returns invalid report bytes."""
    out = tmp_path / f"mail.{fmt}"
    out.write_bytes(b"previous")
    with (
        patch("qureddy.cli._render.shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run") as convert,
    ):
        convert.return_value.stdout = b"private-marker"
        result = CliRunner().invoke(app, [*_ARGS, str(_SAMPLE), "--format", fmt, "-o", str(out)])
    assert result.exit_code == 70
    assert not result.stdout
    assert "private-marker" not in result.stderr
    assert out.read_bytes() == b"previous"
