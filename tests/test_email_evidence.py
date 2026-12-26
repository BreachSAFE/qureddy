# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Captured receipt → CLI import → stable identities and scoped coverage."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"
_DOMAIN = "qureddy.test"
_ARGS = ["scan", "email", _DOMAIN, "--evidence", str(_RECEIPT)]


def test_offline_projection() -> None:
    """A verified message cannot supply Gmail rates or domain readiness."""
    result = CliRunner().invoke(app, [*_ARGS, "--format", "json"])
    assert result.exit_code == 0, result.output
    assert not result.stderr
    scan = ScanResult.model_validate_json(result.stdout)
    assert scan.target.locator == "email://qureddy.test"
    assert scan.target.port is None
    assert_email_score(scan, "delivery", "graded")
    assert scan.summary.readiness.value == "unknown"
    assert len(scan.assets) == 1
    assert len(scan.evidence) == len(scan.findings) == scan.summary.finding_count == 2
    assert {item.evidence_type for item in scan.evidence} == {
        "email.dkim.signature",
        "tls.negotiation",
    }
    assert all(item.severity.value == "info" for item in scan.findings)
    assert {e.id for e in scan.evidence} == {f.evidence_ids[0] for f in scan.findings}
    item = scan.evidence[0]
    assert item.asset_id == scan.assets[0].id
    assert item.evidence_type == "email.dkim.signature"
    assert item.classical_security_level == 112
    assert item.nist_quantum_security_level == 0
    assert {r.scope: r.state.value for r in scan.coverage} == {
        "Saved delivery": "complete",
        "SMTP session": "complete",
        "SMTP certificate": "not_run",
        "MTA-STS policy": "not_run",
        "DANE association": "not_run",
        "Receiver SPF": "not_run",
        "Receiver DMARC": "not_run",
        "Compliance": "not_run",
        "Daily rates": "not_run",
    }
    assert "sender@" not in result.stdout


@pytest.mark.parametrize("source", ["delivery.json", "delivery.eml", "provider.json"])
@pytest.mark.parametrize("options", [[], ["-vvv"]])
def test_mail_identity_has_no_endpoint_placeholders(
    tmp_path: Path, source: str, options: list[str]
) -> None:
    """An offline email domain cannot identify a port, SNI or wallet subject (#1647)."""
    path = _RECEIPT.with_name(source)
    if source == "provider.json":
        path = tmp_path / source
        report = {"domain": _DOMAIN, "compliance": {"ENCRYPTION": "COMPLIANT"}}
        path.write_text(json.dumps({"postmaster": report}), encoding="utf-8")
    args = ["scan", "email", str(path), "--format", "rich4", *options]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.stderr
    identity, marker, _ = result.stdout.partition("Assessment")
    assert marker
    assert "email://qureddy.test" in identity
    fields = {row.split()[0] for row in identity.splitlines() if row.strip()}
    assert {"scan_id", "locator", "host", "scheme", "asset_ids"} <= fields
    assert fields.isdisjoint({"port", "sni", "subject"})


def test_saved_session_posture_uses_only_declared_scope() -> None:
    """A classified SMTP hop has a real interpretation without inferred offers (#1645)."""
    scan = import_email(_DOMAIN, _RECEIPT)
    replay = ScanResult.model_validate_json(scan.model_dump_json())
    assessment = replay.summary.interpretation
    assert assessment is not None
    assert set(assessment.evidence_refs) == {item.id for item in scan.evidence}
    assert assessment.axes.key_exchange.value == "hybrid"
    assert assessment.axes.authentication.value == "classical"
    assert assessment.axes.downgrade_resistance.value == "unknown"
    assert assessment.recommended_action
    assert replay.summary.nist_levels is None
    assert assessment.effective == replay.summary.readiness


def test_rich_detail() -> None:
    """Only the verbose view shows signature and message digests."""
    standard = CliRunner().invoke(app, _ARGS)
    detail = CliRunner().invoke(app, [*_ARGS, "--format", "rich", "-vvv"])
    assert detail.exit_code == standard.exit_code == 0
    assert "RSA-2048" in standard.stdout
    assert "X25519MLKEM768" in standard.stdout
    assert "Signature SHA-256" not in standard.stdout
    assert "Signature SHA-256" in detail.stdout
    assert "18ec565bfaafc2ad" in detail.stdout
    assert "not_run" in detail.stdout
    assert "Hybrid: OK" not in detail.stdout


@pytest.mark.parametrize(
    "domain",
    [
        "unrelated.test",
        "qureddy.test:25",
        "127.0.0.1",
        "sender@unrelated.test",
        "sender@@qureddy.test",
        "https://qureddy.test",
    ],
)
def test_wrong_domain(domain: str) -> None:
    """A user cannot relabel another domain's observations."""
    result = CliRunner().invoke(app, ["scan", "email", domain, "--evidence", str(_RECEIPT)])
    assert result.exit_code == 4
    assert not result.stdout


def test_identity(tmp_path: Path) -> None:
    """Selector reuse cannot collapse different signing keys."""
    before = import_email(_DOMAIN, _RECEIPT)
    replay = import_email("QUREDDY.test.", _RECEIPT)
    assert before.evidence == replay.evidence
    raw = json.loads(_RECEIPT.read_bytes())
    raw["local"]["dkim"]["public_key"]["spki_sha256"] = "a" * 64
    path = tmp_path / "changed.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    after = import_email(_DOMAIN, path)
    assert before.assets == after.assets
    assert before.evidence[0].id != after.evidence[0].id


@pytest.mark.parametrize("field", ["raw_message", "key", "domain", "headers", "match"])
def test_invalid_receipt_preserves_output(tmp_path: Path, field: str) -> None:
    """Failed imports preserve reports and never echo raw values."""
    raw = json.loads(_RECEIPT.read_bytes())
    sig = raw["local"]["dkim"]
    if field == "raw_message":
        sig["body"] = "private-input-marker"
    elif field == "key":
        sig["public_key"]["owner"] = "private-input-marker"
    elif field == "domain":
        raw["postmaster"]["domain"] = "private-input-marker"
    elif field == "headers":
        sig["signed_headers"] = ["subject"]
    else:
        sig["from_domain_match"] = False
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    out = tmp_path / "report"
    out.write_bytes(b"before")
    result = CliRunner().invoke(
        app, ["scan", "email", _DOMAIN, "--evidence", str(path), "-o", str(out)]
    )
    assert result.exit_code == 4
    assert "private-input-marker" not in result.output
    assert out.read_bytes() == b"before"


def test_protect_input(tmp_path: Path) -> None:
    """Refuse an alias for the input file before opening the output buffer."""
    path = tmp_path / "receipt.json"
    path.write_bytes(_RECEIPT.read_bytes())
    result = CliRunner().invoke(
        app, ["scan", "email", _DOMAIN, "--evidence", str(path), "-o", str(path)]
    )
    assert result.exit_code == 4
    assert path.read_bytes() == _RECEIPT.read_bytes()


def test_empty_postmaster_page(tmp_path: Path) -> None:
    """Empty or paginated domain reports cannot create positive verification."""
    raw = json.loads(_RECEIPT.read_bytes())
    raw["local"] = None
    raw["postmaster"].update(daily=[], partial=True, compliance={})
    path = tmp_path / "report.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    scan = import_email(_DOMAIN, path)
    assert [v.state.value for v in scan.coverage] == ["not_run", "partial", "partial"]
    assert scan.evidence[0].evidence_type == "email.postmaster"
    assert scan.evidence[0].algorithm is None
    assert scan.findings == ()
