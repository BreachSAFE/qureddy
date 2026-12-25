# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Score one scope at a time. Replay redacted evidence without borrowing another grade."""

from __future__ import annotations

import json
import re
from io import BytesIO
from pathlib import Path

import pytest

from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email

_MAIL = Path(__file__).parent / "fixtures/email"
_TIME = "2026-12-24T21:53:53Z"
_TXT = {
    "qureddy.test": "v=spf1 -all",
    "_dmarc.qureddy.test": "v=DMARC1; p=reject",
    "_mta-sts.qureddy.test": "v=STSv1; id=abc1",
    "_smtp._tls.qureddy.test": "v=TLSRPTv1; rua=mailto:tls@qureddy.test",
}


def _snapshot(tmp_path: Path, *, mixed: bool = False, errors: bool = False) -> ScanResult:
    receipt = json.loads((_MAIL / "delivery.json").read_bytes()) if mixed else {}
    receipt.update(
        domain="qureddy.test",
        dns=[
            {
                "name": owner,
                "rrtype": "TXT",
                "source": "test",
                "observed_at": _TIME,
                "status": "error" if errors else "answer",
                "values": [] if errors else [value],
            }
            for owner, value in _TXT.items()
        ],
    )
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(receipt))
    return import_email(None, path)


def test_policy_does_not_raise_delivery_grade(tmp_path: Path) -> None:
    policy = _snapshot(tmp_path)
    mixed = _snapshot(tmp_path, mixed=True)
    assert mixed.summary.quscore == import_email(None, _MAIL / "delivery.json").summary.quscore
    assert mixed.summary.policy_score == policy.summary.quscore
    assert policy.summary.quscore.score == 625
    assert policy.summary.quscore.scope == "policy"
    assert len(policy.summary.quscore.factors) == 4
    linked = {e.id for e in mixed.evidence if e.dns}
    assert {f.source for f in mixed.summary.policy_score.factors} == linked
    for finding in mixed.findings:
        if finding.rule_id in {"email.spf", "email.dmarc", "email.mta_sts", "email.tls_rpt"}:
            assert mixed.quscore_for(finding) == mixed.summary.policy_score
    assert ScanResult.model_validate_json(mixed.model_dump_json()) == mixed


def test_failed_collection_remains_unmeasured(tmp_path: Path) -> None:
    score = _snapshot(tmp_path, errors=True).summary.quscore
    assert score.status == "insufficient"
    assert score.score is None
    assert not score.factors


def test_secondary_score_replay_is_checked(tmp_path: Path) -> None:
    data = _snapshot(tmp_path, mixed=True).model_dump(mode="json")
    data["summary"]["policy_score"]["factors"][0]["points"] += 17
    with pytest.raises(ValueError, match="policy score"):
        ScanResult.model_validate(data)


@pytest.mark.parametrize(("algorithm", "expected"), [("rsa-sha256", 361), ("rsa-sha1", 300)])
def test_signature_declaration_has_no_verification_credit(algorithm: str, expected: int) -> None:
    raw = (_MAIL / "delivery.eml").read_bytes().replace(b"rsa-sha256", algorithm.encode())
    if algorithm == "rsa-sha1":
        raw = re.sub(rb"bh=[^;]+;", b"bh=AAAAAAAAAAAAAAAAAAAAAAAAAAA=;", raw, count=1)
    score = import_email(None, BytesIO(raw)).summary.quscore
    assert score.score == expected
    assert score.dkim == ("unchecked",)
    assert score.signature_points is score.dkim_points is None
    assert score.factors[0].category.value == "declaration"
    assert "unverified" in score.limitation.lower()


def test_examined_unsigned_is_measured(tmp_path: Path) -> None:
    path = tmp_path / "unsigned.eml"
    path.write_bytes(b"From: author@qureddy.test\r\n\r\nBody")
    score = import_email(None, path).summary.quscore
    assert (score.score, score.status, score.dkim_points) == (300, "adverse", 0)
    assert score.signature_points is None
