# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved peer check → primary scope → independently attributed policy and transport."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.cbom_interpretation import document_action
from qureddy.output.email_document import validate_report_header
from qureddy.output.rich4.assessment import print_outcome
from qureddy.scanners.email.report import import_email

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"


def _report(
    tmp_path: Path, session: dict[str, str] | None, *, provider: bool = False
) -> ScanResult:
    profile = json.loads(_PROFILE.read_bytes())
    if provider:
        profile["postmaster"] = {
            "domain": profile["domain"],
            "compliance": {"ENCRYPTION": "COMPLIANT"},
        }
    if session is not None:
        profile["local"] = {
            "run_id": "a" * 32,
            "author_domain": profile["domain"],
            "transport": {
                "utc": "2026-12-24T00:00:00Z",
                "client_ip": "127.0.0.1",
                "receiver_ip": "127.0.0.1",
                **session,
            },
        }
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    result = import_email(None, path)
    return ScanResult.model_validate_json(result.model_dump_json())


@pytest.mark.parametrize("provider", [False, True])
def test_failed_peer_without_tls_grade_stays_primary(tmp_path: Path, provider: bool) -> None:
    session = {"outcome": "unknown", "certificate_validation": "fail"}
    result = _report(tmp_path, session, provider=provider)
    grade = result.summary.quscore
    assert isinstance(grade, EmailScore)
    assert (grade.scope, grade.peer_validation, grade.status) == ("transport", "fail", "adverse")
    assert grade.score is grade.rating is grade.smtp_tls_points is None
    policy = result.summary.policy_score
    assert policy is not None
    assert (policy.scope, policy.score) == ("policy", 750)
    findings = {finding.rule_id: finding for finding in result.findings}
    assert result.quscore_for(findings["email.smtp.session"]) == grade
    assert result.quscore_for(findings["email.dmarc"]) == policy

    stream = StringIO()
    print_outcome(Console(file=stream, width=120, highlight=False), result, verbosity=0)
    text = " ".join(stream.getvalue().split())
    assert "QuScore Adverse · SMTP transport" in text
    assert "TLS peer check fail" in text
    assert "Resolve the SMTP peer certificate validation failure" in text
    assert "Policy QuScore 750 (A) · Email policy" in text


def test_ungraded_transport_card_names_the_peer_failure_and_separate_policy(tmp_path: Path) -> None:
    """The ungraded document uses the limitation even when it omits the action card."""
    result = _report(tmp_path, {"outcome": "unknown", "certificate_validation": "fail"})
    summary = result.summary
    reason = "SMTP peer check failed. No numeric transport grade. DNS policy 750 (A) assessed separately."
    assert summary.quscore_reason == reason
    assert document_action(summary, "Check the peer.") == f"{reason} Check the peer."
    levels = sorted(summary.nist_quantum_security_levels or ())
    inventory = ", ".join(map(str, levels)) or "Unreported"
    header = (
        f"QuReddy Report v{result.scan.scanner_version} TARGET {result.target.locator} "
        f"QUSCORE™ Ungraded Transport · Adverse {reason} READINESS unknown NIST INVENTORY {inventory}"
    )
    validate_report_header(result, header)
    with pytest.raises(RuntimeError):
        validate_report_header(result, header.replace("Ungraded Transport", "750 A Transport"))


@pytest.mark.parametrize(
    "session",
    [None, {"outcome": "unknown"}, {"outcome": "unknown", "certificate_validation": "unchecked"}],
)
def test_absent_or_unknown_transport_preserves_policy_fallback(
    tmp_path: Path, session: dict[str, str] | None
) -> None:
    result = _report(tmp_path, session)
    grade = result.summary.quscore
    assert isinstance(grade, EmailScore)
    assert (grade.scope, grade.score, grade.status) == ("policy", 750, "limited")
    assert result.summary.policy_score is None


@pytest.mark.parametrize(
    ("session", "expected"),
    [
        ({"outcome": "starttls_failed"}, 300),
        (
            {
                "outcome": "encrypted",
                "tls": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "group": "X25519MLKEM768",
                "certificate_validation": "fail",
            },
            599,
        ),
    ],
)
def test_numeric_adverse_grade_stays_independent(
    tmp_path: Path, session: dict[str, str], expected: int
) -> None:
    result = _report(tmp_path, session)
    grade = result.summary.quscore
    assert isinstance(grade, EmailScore)
    assert (grade.scope, grade.score, grade.status) == ("transport", expected, "adverse")
    assert result.summary.policy_score is not None
    assert result.summary.policy_score.score == 750
