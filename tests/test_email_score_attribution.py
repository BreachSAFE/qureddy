# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Mixed mail receipts → subject-specific scores and CSV evidence without scope leakage."""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import Finding

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"
_DOMAIN = "qureddy.test"
_LOCAL = {"run_id": "a" * 32, "author_domain": _DOMAIN}
_SESSION = {
    "utc": "2026-12-24T00:00:00Z",
    "client_ip": "127.0.0.1",
    "receiver_ip": "127.0.0.1",
    "outcome": "unknown",
}


def _report(tmp_path: Path, **data: object) -> ScanResult:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    report = import_email(None, path)
    return ScanResult.model_validate_json(report.model_dump_json())


def _finding(report: ScanResult, rule: str) -> Finding:
    (finding,) = (row for row in report.findings if row.rule_id == rule)
    return finding


def _csv(report: ScanResult, rule: str) -> dict[str, str]:
    stream = StringIO()
    render_prisma_csv(report, stream)
    stream.seek(0)
    (row,) = (item for item in csv.DictReader(stream) if item["rule_id"] == rule)
    return row


def _ungraded(report: ScanResult, rule: str, scope: str) -> EmailScore:
    finding = _finding(report, rule)
    score = report.quscore_for(finding)
    assert isinstance(score, EmailScore)
    assert (score.scope, score.score, score.status) == (scope, None, "insufficient")
    assert not score.factors
    row = _csv(report, rule)
    assert row["quscore_score"] == row["quscore_rating"] == ""
    assert f"quscore_scope:{scope}" in row["Description"]
    assert "quscore_status:insufficient" in row["Description"]
    assert row["evidence_id"] in finding.evidence_ids
    return score


@pytest.mark.parametrize("with_dns", [True, False])
def test_unknown_smtp_cannot_borrow_provider_grade(tmp_path: Path, *, with_dns: bool) -> None:
    data = json.loads(_PROFILE.read_bytes()) if with_dns else {"domain": _DOMAIN}
    data["local"] = {**_LOCAL, "transport": _SESSION}
    data["postmaster"] = {"domain": _DOMAIN, "compliance": {"ENCRYPTION": "COMPLIANT"}}
    report = _report(tmp_path, **data)
    assert _csv(report, "email.postmaster")["quscore_score"] == "400"
    assert report.summary.quscore == report.quscore_for(_finding(report, "email.postmaster"))
    _ungraded(report, "email.smtp.session", "transport")


@pytest.mark.parametrize("gap", ["unassessed", "delegated"])
def test_unresolved_dns_cannot_borrow_receipt_policy(tmp_path: Path, gap: str) -> None:
    policy = {"policy_domain": _DOMAIN, "dmarc": "reject"}
    spf = next(row for row in json.loads(_PROFILE.read_bytes())["dns"] if row["name"] == _DOMAIN)
    if gap == "unassessed":
        spf.update(status="error", values=[], dnssec="indeterminate")
    else:
        spf["values"] = ["v=spf1 redirect=_spf.qureddy.test"]
    report = _report(tmp_path, domain=_DOMAIN, dns=[spf], local={**_LOCAL, "policy": policy})
    assert _csv(report, "email.delivery")["quscore_score"] == "450"
    score = _ungraded(report, "email.spf", "policy")
    assert score == report.summary.policy_score
    assert score.policy_gaps == (f"email.spf.{gap}",)
    assert "SPF" in _csv(report, "email.spf")["quscore_reason"]


@pytest.mark.parametrize("rule", ["email.dmarc", "email.smtp.session"])
def test_cross_asset_primary_never_reaches_csv(tmp_path: Path, rule: str) -> None:
    """A detached or stale reference must leave the single-evidence cells empty."""
    report = _report(
        tmp_path, **json.loads(_PROFILE.read_bytes()), local={**_LOCAL, "transport": _SESSION}
    )
    finding = _finding(report, rule)
    sources = {e.id: e for e in report.evidence}
    first = sources[finding.evidence_ids[0]]
    sources[first.id] = first.model_copy(update={"asset_id": "unrelated"})
    assert finding.primary_evidence(sources) is None
    changed = report.model_copy(update={"evidence": tuple(sources.values())})
    row = _csv(changed, rule)
    assert row["evidence_id"] == row["evidence_type"] == ""
    assert row["evidence_ids"].split() == list(finding.evidence_ids)


@pytest.mark.parametrize("with_receipt", [True, False])
def test_scored_publisher_is_not_duplicated(tmp_path: Path, *, with_receipt: bool) -> None:
    profile = json.loads(_PROFILE.read_bytes())
    if with_receipt:
        profile["local"] = {**_LOCAL, "policy": {"dmarc": "reject", "policy_domain": _DOMAIN}}
    report = _report(tmp_path, **profile)
    assert report.summary.quscore == report.quscore_for(_finding(report, "email.spf"))
    assert report.summary.policy_score is None
    assert _csv(report, "email.spf")["quscore_score"] == "750"
    if with_receipt:
        assert _csv(report, "email.delivery")["quscore_score"] == "450"
