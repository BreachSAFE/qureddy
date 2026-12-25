# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DMARC policy selection → effective request → one attributed publisher factor."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email

_DOMAIN = "qureddy.test"
_CHILD = f"news.{_DOMAIN}"


def _txt(owner: str, value: str) -> dict[str, object]:
    return {
        "name": f"_dmarc.{owner}",
        "rrtype": "TXT",
        "source": "fixture",
        "observed_at": "2026-12-24T21:53:53Z",
        "values": [value],
    }


def _report(tmp_path: Path, **data: object) -> ScanResult:
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = import_email(None, path)
    return ScanResult.model_validate_json(result.model_dump_json())


def _check(result: ScanResult, points: int) -> None:
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.scope == "policy"
    assert score.score == 300 + points
    assert score.method == "email-policy-v3"
    assert [factor.points for factor in score.factors] == [points]


@pytest.mark.parametrize(
    ("policy", "expected", "points"),
    [
        ("p=none", "none", 0),
        ("p=quarantine", "quarantine", 100),
        ("p=reject", "reject", 150),
        ("p=reject; t=y", "quarantine", 100),
        ("p=quarantine; t=y", "none", 0),
    ],
)
def test_effective_request(tmp_path: Path, policy: str, expected: str, points: int) -> None:
    result = _report(tmp_path, domain=_DOMAIN, dns=[_txt(_DOMAIN, f"v=DMARC1; {policy}")])
    _check(result, points)
    finding = next(item for item in result.findings if item.rule_id == "email.dmarc")
    assert finding.dmarc_request == expected
    if policy == "p=none":
        assert finding.severity.value == "medium"


@pytest.mark.parametrize("source", ["dns", "receipt"])
def test_inherited_subdomain_uses_effective_request(tmp_path: Path, source: str) -> None:
    if source == "dns":
        parent = _txt(_DOMAIN, "v=DMARC1; p=none; sp=reject; t=y; psd=n")
        result = _report(tmp_path, domain=_CHILD, dns=[parent, _txt(_CHILD, "unrelated")])
    else:
        policy = {"policy_domain": _DOMAIN, "dmarc": "none", "sp": "reject", "t": "y"}
        local = {"run_id": "a" * 32, "author_domain": _CHILD, "policy": policy}
        result = _report(tmp_path, local=local)
    _check(result, 100)


def test_effective_disposition_changes_the_finding_hash(tmp_path: Path) -> None:
    hashes = set()
    for value in ("reject", "quarantine"):
        report = _report(tmp_path, domain=_DOMAIN, dns=[_txt(_DOMAIN, f"v=DMARC1; p={value}")])
        hashes.add(next(f.finding_hash for f in report.findings if f.rule_id == "email.dmarc"))
    assert len(hashes) == 2


def test_replay_cannot_move_reject_credit_to_quarantine(tmp_path: Path) -> None:
    report = _report(tmp_path, domain=_DOMAIN, dns=[_txt(_DOMAIN, "v=DMARC1; p=reject")])
    data = report.model_dump(mode="json")
    row = next(f for f in data["findings"] if f["rule_id"] == "email.dmarc")
    row["dmarc_request"] = "quarantine"
    with pytest.raises(ValueError, match="email score"):
        ScanResult.model_validate(data)


@pytest.mark.parametrize(
    ("author", "points"),
    [(_DOMAIN, 150), (_DOMAIN.upper(), 150), (_CHILD.upper(), 0)],
)
def test_receipt_policy_matches_dns_case_insensitively(
    tmp_path: Path, author: str, points: int
) -> None:
    policy = {"policy_domain": _DOMAIN.upper(), "dmarc": "reject", "sp": "none"}
    local = {"run_id": "b" * 32, "author_domain": author, "policy": policy}
    _check(_report(tmp_path, local=local), points)
