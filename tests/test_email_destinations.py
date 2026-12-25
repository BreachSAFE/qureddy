# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""RFC 8460 permits HTTPS destinations whose paths may identify a recipient."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email_policy import ReportDestinations

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"


@pytest.mark.parametrize("fmt", ["rich4", "json", "jsonl", "cbom", "nuclei", "csv"])
def test_sanitize_report_origin(tmp_path: Path, fmt: str) -> None:
    """No path, fragment or query escapes the input model."""
    raw = json.loads(_RECEIPT.read_bytes())
    raw["local"]["contacts"]["tls_reports"].append(
        "https://Reports.example:8443/private-marker?x=private-marker#private-marker"
    )
    path = tmp_path / "mixed destinations.json"
    path.write_text(json.dumps(raw))
    args = ["scan", "email", "qureddy.test", "--evidence", str(path), "--format", fmt]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "private-marker" not in result.output
    if fmt == "json":
        observed = json.loads(result.stdout)["evidence"][1]["email"]["contacts"]
        assert observed["tls_reports"] == [
            "mailto:tls@qureddy.test",
            "https://reports.example:8443",
        ]


@pytest.mark.parametrize(
    "value",
    ["http://reports.test", "https://user@reports.test", "https:///x", "https://bad:99999", ""],
)
def test_invalid_tls_report(value: str) -> None:
    with pytest.raises(ValidationError):
        ReportDestinations(administrator=None, dmarc_reports=(), tls_reports=(value,))


def test_https_is_specific_to_tls_reports() -> None:
    with pytest.raises(ValidationError):
        ReportDestinations(
            administrator=None, dmarc_reports=("https://example.test",), tls_reports=()
        )
