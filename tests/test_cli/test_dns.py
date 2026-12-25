# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNS snapshot → one redacted, portless report with no network access."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import ScanResult

_SAMPLE = Path(__file__).parents[1] / "fixtures/dns/snapshot.json"
_PRIVATE = "private-contact@qureddy.test"
_ARGS = ["scan", "dns", str(_SAMPLE)]


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """An invalid file or an unconfigured domain must never trigger a lookup."""

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail("DNS snapshot import attempted network access")

    monkeypatch.setattr("dns.resolver.Resolver.resolve", unexpected)
    monkeypatch.setattr("socket.getaddrinfo", unexpected)
    monkeypatch.setattr("socket.socket.connect", unexpected)


def test_dns_snapshot_json_preserves_references_without_record_values() -> None:
    result = CliRunner().invoke(app, [*_ARGS, "--format", "json"])
    assert result.exit_code == 0, result.output
    report = ScanResult.model_validate_json(result.stdout)
    assert report.target.locator == "qureddy:dns:qureddy.test"
    assert report.target.port is None
    assert report.scan.scanner_name == "dns"
    assert report.scan.total_attempts == 0
    (asset,) = report.assets
    assert asset.asset_type == "dns.domain"
    assert asset.locator == report.target.locator
    assert {row.asset_id for row in report.evidence} == {asset.id}
    evidence_ids = {row.id for row in report.evidence}
    assert len(evidence_ids) == len(report.evidence) == 3
    assert all(set(item.evidence_ids) <= evidence_ids for item in report.findings)
    assert {row.dns.rrtype for row in report.evidence if row.dns} == {"TXT", "MX", "TLSA"}
    assert _PRIVATE not in result.output
    assert "10 mx.qureddy.test." not in result.output
    assert all("values" not in row["dns"] for row in json.loads(result.stdout)["evidence"])


def test_dns_snapshot_file_keeps_reported_trust_separate(tmp_path: Path) -> None:
    output = tmp_path / "saved report.json"
    result = CliRunner().invoke(app, [*_ARGS, "--format", "json", "-o", str(output)])
    assert result.exit_code == 0, result.output
    assert not result.stdout
    report = json.loads(output.read_bytes())
    assert any(row["dns"]["dnssec"] == "secure" for row in report["evidence"])
    assert any(row["state"] == "complete" for row in report["coverage"])
    (validation,) = [row for row in report["coverage"] if row["collector"] == "DNSSEC"]
    assert validation["scope"] == "Local chain validation"
    assert validation["state"] == "not_run"


def test_dns_verbose_rich_shows_one_redacted_table() -> None:
    result = CliRunner().invoke(app, [*_ARGS, "--format", "rich4", "-vvv"], terminal_width=120)
    assert result.exit_code == 0, result.output
    assert result.stdout.count("DNS observations · qureddy.test") == 1
    assert "Reported DNSSEC" in result.stdout
    assert "nodata" in result.stdout
    assert "not_run" in result.stdout
    assert _PRIVATE not in result.output


@pytest.mark.parametrize("case", ["malformed", "missing", "bare-domain"])
def test_bad_dns_source_is_private_and_preserves_output(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    source = Path("qureddy.test" if case == "bare-domain" else "private-customer.json")
    if case == "malformed":
        source.write_bytes(_SAMPLE.read_bytes()[:-3])
    output = tmp_path / "report.json"
    output.write_bytes(b"previous report")
    result = CliRunner().invoke(
        app, ["scan", "dns", str(source), "--format", "json", "-o", str(output)]
    )
    assert result.exit_code == 4, result.output
    assert not result.stdout
    assert result.stderr
    assert "private-customer" not in result.stderr
    assert _PRIVATE not in result.stderr
    assert "Traceback" not in result.stderr
    assert output.read_bytes() == b"previous report"


@pytest.mark.parametrize("alias", ["same", "hardlink_to", "symlink_to"])
def test_dns_output_cannot_replace_snapshot(tmp_path: Path, alias: str) -> None:
    source = tmp_path / "input.json"
    source.write_bytes(_SAMPLE.read_bytes())
    output = source
    if alias != "same":
        output = tmp_path / "alias.json"
        getattr(output, alias)(source)
    result = CliRunner().invoke(
        app, ["scan", "dns", str(source), "--format", "json", "-o", str(output)]
    )
    assert result.exit_code == 4, result.output
    assert not result.stdout
    assert source.samefile(output)
    assert output.read_bytes() == _SAMPLE.read_bytes()


def test_dns_compact_output_preserves_coverage() -> None:
    result = CliRunner().invoke(app, [*_ARGS, "--format", "json", "--compact"])
    assert result.exit_code == 0, result.output
    assert len(result.stdout.splitlines()) == 1
    assert json.loads(result.stdout)["coverage"][1]["state"] == "not_run"


def test_dns_snapshot_is_in_the_image_examples() -> None:
    root = Path(__file__).parents[2]
    relative = _SAMPLE.relative_to(root).as_posix()
    assert f"!{relative}" in (root / ".dockerignore").read_text().splitlines()
    dockerfile = (root / "Dockerfile").read_text()
    assert f"COPY {relative} /dns/" in dockerfile
    assert "COPY --from=examples / /tests/artifacts/" in dockerfile
