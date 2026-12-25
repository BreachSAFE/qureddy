# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Synthetic Postmaster v2 exports → canonical evidence → offline output contracts.

No authorized account export is available. These cases exercise the published
domains.getComplianceStatus schema without claiming live provider verification.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email import PostmasterReport
from qureddy.scanners.email.report import import_email
from tests.conformance.harness import official_errors, semantic_errors

_DOMAIN = "mail.example.test"
_ROW = {"requirement": "ONE_CLICK_UNSUBSCRIBE", "status": {"status": "COMPLIANT"}}


def _saved(root: Path, child: dict[str, object] | None) -> Path:
    parent = {
        "domainId": "example.test",
        "rowData": [{"requirement": "SPF", "status": {"status": "COMPLIANT"}}],
        "deliverabilityStatusVerdict": {
            "state": {"status": "NEEDS_WORK"},
            "reason": "SMTP_ERRORS_HIGH",
        },
    }
    response: dict[str, object] = {
        "name": f"domains/{_DOMAIN}/complianceStatus",
        "complianceData": parent,
    }
    if child is not None:
        response["subdomainComplianceData"] = {"domainId": _DOMAIN, **child}
    path = root / "receipt.json"
    path.write_text(json.dumps({"postmaster_v2": {"domain": _DOMAIN, "compliance": response}}))
    return path


def _render(path: Path, fmt: str) -> str:
    result = CliRunner().invoke(
        app, ["scan", "email", _DOMAIN, "--evidence", str(path), "--format", fmt]
    )
    assert result.exit_code == 0, result.output
    assert not result.stderr
    return result.stdout


def test_domain_verdicts_in_all_reports(tmp_path: Path) -> None:
    """Different verdict and row states must survive, without parent data or crypto assets."""
    child = {
        "rowData": [_ROW],
        "deliverabilityStatusVerdict": {
            "state": {"status": "COMPLIANT"},
            "reason": "USER_FEEDBACK_POSITIVE",
        },
        "oneClickUnsubscribeVerdict": {
            "status": {"status": "NEEDS_WORK"},
            "reason": "NO_UNSUB_GENERAL",
        },
        "honorUnsubscribeVerdict": {"status": {"status": "STATE_UNSPECIFIED"}},
    }
    path = _saved(tmp_path, child)
    scan = json.loads(_render(path, "json"))
    report = scan["evidence"][0]["email"]
    assert report["domain"] == _DOMAIN
    assert report["compliance"] == {"ONE_CLICK_UNSUBSCRIBE": "COMPLIANT"}
    assert report["verdicts"] == {
        "deliverability_status": {"status": "COMPLIANT", "reason": "USER_FEEDBACK_POSITIVE"},
        "one_click_unsubscribe": {"status": "NEEDS_WORK", "reason": "NO_UNSUB_GENERAL"},
        "honor_unsubscribe": {"status": "STATE_UNSPECIFIED", "reason": None},
    }
    assert scan["coverage"][-2]["state"] == "partial"
    summary = json.loads(_render(path, "jsonl").splitlines()[-1])
    assert summary["email_evidence"][0]["email"] == report
    bom = json.loads(_render(path, "cbom"))
    assert not official_errors(bom)
    assert not semantic_errors(bom)
    assert not bom.get("components")
    properties = {item["name"]: item["value"] for item in bom["metadata"]["properties"]}
    assert json.loads(properties["qureddy:email.postmaster"]) == report
    rich = _render(path, "rich4")
    for value in (_DOMAIN, "USER_FEEDBACK_POSITIVE", "NO_UNSUB_GENERAL", "STATE_UNSPECIFIED"):
        assert value in rich
    for value in ("SMTP_ERRORS_HIGH", "subdomainComplianceData", "domains/mail.example.test"):
        assert value not in rich + json.dumps([scan, summary, bom])


def test_verdict_only_distinguishes_missing_from_unknown(tmp_path: Path) -> None:
    """An absent verdict, an empty status and Google's explicit unknown are distinct."""
    path = _saved(
        tmp_path,
        {
            "honorUnsubscribeVerdict": {"status": {}, "reason": "NOT_HONORING"},
            "deliverabilityStatusVerdict": {
                "state": {"status": "STATE_UNSPECIFIED"},
                "reason": "REASON_UNSPECIFIED",
            },
        },
    )
    scan = import_email(_DOMAIN, path)
    report = scan.evidence[0].email
    assert isinstance(report, PostmasterReport)
    assert report.compliance == {}
    assert "one_click_unsubscribe" not in report.verdicts
    assert report.verdicts["honor_unsubscribe"].status is None
    assert report.verdicts["deliverability_status"].status == "STATE_UNSPECIFIED"
    assert scan.coverage[-2].state.value == "partial"
    assert "Verdicts only" in scan.coverage[-2].reason
    assert "Compliance partial" in scan.findings[0].description
    assert "Status missing" in _render(path, "rich4")


def test_parent_verdict_is_unavailable_to_child(tmp_path: Path) -> None:
    """A parent-only response carries a scope marker without a finding for the child."""
    path = _saved(tmp_path, None)
    scan = import_email(_DOMAIN, path)
    report = scan.evidence[0].email
    assert isinstance(report, PostmasterReport)
    assert report.parent_only == "example.test"
    assert not report.verdicts
    assert scan.coverage[-2].state.value == "partial"
    assert not scan.findings
    assert "SMTP_ERRORS_HIGH" not in scan.model_dump_json() + _render(path, "cbom")


@pytest.mark.parametrize(
    "child",
    [
        {"domainId": "other.example.test"},
        {"rowData": [_ROW, _ROW]},
        {"rowData": [{"requirement": "private-marker", "status": {}}]},
        {"oneClickUnsubscribeVerdict": {"link": "https://example.test/private-marker"}},
        {"oneClickUnsubscribeVerdict": {"status": {"status": "private-marker"}}},
        {"deliverabilityStatusVerdict": {"state": {"account": "private-marker"}}},
        {"deliverabilityStatusVerdict": {"status": {"status": "NEEDS_WORK"}}},
        {"honorUnsubscribeVerdict": {"reason": "private-marker"}},
        {"honorUnsubscribeVerdict": {"reason": "NO_UNSUB_GENERAL"}},
        {"honorUnsubscribeVerdict": {"status": {"status": "COMPLIANT"}, "reason": "NOT_HONORING"}},
    ],
)
def test_invalid_verdict_is_private(tmp_path: Path, child: dict[str, object]) -> None:
    """Reject unknown fields, cross-family reasons and wrong domains without echoing input."""
    path = _saved(tmp_path, child)
    result = CliRunner().invoke(
        app, ["scan", "email", _DOMAIN, "--evidence", str(path), "--format", "json"]
    )
    assert result.exit_code == 4
    assert not result.stdout
    assert "private-marker" not in result.stderr


def test_normalized_verdict_has_the_same_scope_checks(tmp_path: Path) -> None:
    """Normalized input must not bypass domain, reason or HTTP error validation."""
    report = {
        "domain": _DOMAIN,
        "verdicts": {"honor_unsubscribe": {"status": "NEEDS_WORK", "reason": "NOT_HONORING"}},
    }
    path = tmp_path / "normalized.json"
    path.write_text(json.dumps({"postmaster": report}))
    scan = import_email(_DOMAIN, path)
    assert scan.evidence[0].email == PostmasterReport.model_validate(report)
    assert scan.coverage[-2].state.value == "partial"
    for extra in (
        {"parent_only": "example.test"},
        {"compliance_error": 503},
        {"verdicts": {"honor_unsubscribe": {"reason": "SMTP_ERRORS_HIGH"}}},
        {"verdicts": {"one_click_unsubscribe": {"reason": "private-marker"}}},
        {"verdicts": {"honor_unsubscribe": {"account": "private-marker"}}},
    ):
        with pytest.raises(ValidationError):
            PostmasterReport.model_validate({**report, **extra})
