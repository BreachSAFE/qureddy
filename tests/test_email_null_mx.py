# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved MX answer → inbound transport applicability → offline CLI findings.

Vary the lab profile's MX set because the original only covers an active exchanger.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.models import Readiness, Severity
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import Finding, ScanResult

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"
_CONTROLS = ("email.dane", "email.mta_sts")


def _receipt(tmp_path: Path, *values: str, dnssec: str = "secure", full: bool = False) -> Path:
    profile = json.loads(_PROFILE.read_bytes())
    mx = next(row for row in profile["dns"] if row["rrtype"] == "MX")
    mx.update(values=values, dnssec=dnssec)
    path = tmp_path / "domain.json"
    snapshot = profile if full else {"domain": profile["domain"], "dns": [mx]}
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    return path


def test_null_mx_is_a_completed_offline_scan(tmp_path: Path) -> None:
    """A lone 0 . communicates an explicit choice even without any saved TXT."""
    path = _receipt(tmp_path, "0 .")
    run = CliRunner().invoke(app, ["scan", "email", str(path), "--offline"])
    assert run.exit_code == 0, run.stderr
    text = " ".join(run.stdout.split())
    assert "Null MX" in text
    assert "accepts no mail" in text
    assert "not applicable" in text
    assert "RFC 7505" in text
    assert "Supply a saved SMTP session" not in text


def _by_rule(result: ScanResult) -> dict[str, Finding]:
    return {row.rule_id: row for row in result.findings}


def test_null_mx_references_only_the_recipient_mx(tmp_path: Path) -> None:
    """A saved policy body or unrelated TLSA must not imply a route exists."""
    result = import_email(None, _receipt(tmp_path, "0 .", full=True))
    mx = next(row for row in result.evidence if row.evidence_type == "dns.mx")
    findings = _by_rule(result)
    for rule in _CONTROLS:
        finding = findings[rule]
        assert finding.finding_type == f"{rule}.not_applicable"
        assert finding.severity is Severity.INFO
        assert finding.readiness is Readiness.NOT_APPLICABLE
        assert finding.evidence_ids == (mx.id,)


@pytest.mark.parametrize("value", ["0 .", " 00\t. "])
def test_null_mx_keeps_sender_policy_separate(tmp_path: Path, value: str) -> None:
    """RFC 7505 §4.2 does not make a Null MX an SPF policy or a DKIM verdict."""
    result = import_email(None, _receipt(tmp_path, value, full=True))
    kinds = {row.finding_type for row in result.findings}
    assert "email.dane.not_applicable" in kinds
    assert {"email.spf.observed", "email.dmarc.observed", "email.tls_rpt.observed"} <= kinds


def test_null_mx_does_not_grade_a_delivery(tmp_path: Path) -> None:
    result = import_email(None, _receipt(tmp_path, "0 ."))
    assert result.scan.status == "completed"
    assert result.summary.failure_category is None
    assert result.summary.quscore
    assert result.summary.quscore.score is None


@pytest.mark.parametrize(
    ("values", "reason"),
    [(("0 .", "10 mx.qureddy.test."), "other mail exchangers"), (("1 .",), "preference")],
)
def test_invalid_mx_is_not_a_no_service_declaration(
    tmp_path: Path, values: tuple[str, ...], reason: str
) -> None:
    result = import_email(None, _receipt(tmp_path, *values))
    findings = _by_rule(result)
    for rule in _CONTROLS:
        finding = findings[rule]
        assert finding.finding_type == f"{rule}.invalid"
        assert reason in finding.description
        assert finding.readiness is Readiness.UNKNOWN


def test_bogus_mx_cannot_establish_no_service(tmp_path: Path) -> None:
    result = import_email(None, _receipt(tmp_path, "0 .", dnssec="bogus"))
    kinds = {row.finding_type for row in result.findings}
    assert "email.dane.invalid" in kinds
    assert "email.mta_sts.unassessed" in kinds
