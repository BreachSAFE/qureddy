# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Keep mixed-message scores and DMARC credit bound to the observations that earned them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email

_DELIVERY = Path(__file__).parent / "fixtures/email/delivery.json"
_TIME = "2026-12-24T21:53:51Z"
_DOMAIN = "qureddy.test"
_RECEIVER = {"receiver_dkim": "pass", "observed_at": _TIME, "authserv_id": "mx.receiver.test"}


def _import(tmp_path: Path, **payload: object) -> ScanResult:
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    scan = import_email(None, path)
    assert ScanResult.model_validate_json(scan.model_dump_json()) == scan
    return scan


@pytest.mark.parametrize(("verified", "expected"), [(True, 606), (False, 300)])
def test_local_verification_precedes_receiver_claim(
    tmp_path: Path, verified: bool, expected: int
) -> None:
    local = json.loads(_DELIVERY.read_bytes())["local"]
    del local["transport"]
    local["dkim"]["verified"] = verified
    local["source"] = "microsoft365"
    local["policy"].update(_RECEIVER)
    scan = _import(tmp_path, local=local)
    score = scan.summary.quscore
    assert isinstance(score, EmailScore)
    assert (score.scope, score.score) == ("message", expected)
    signature = next(f for f in scan.findings if f.rule_id == "email.dkim.signature")
    assert scan.quscore_for(signature) == score
    assert {part.source for part in score.factors} == set(signature.evidence_ids)


def test_receiver_only_result_keeps_its_grade_without_replacing_delivery(tmp_path: Path) -> None:
    local = json.loads(_DELIVERY.read_bytes())["local"]
    receiver = {
        "run_id": "a" * 32,
        "author_domain": _DOMAIN,
        "source": "microsoft365",
        "message_sha256": "b" * 64,
        "policy": _RECEIVER,
    }
    scan = _import(tmp_path, deliveries=[receiver, local])
    score = scan.summary.quscore
    assert isinstance(score, EmailScore)
    assert (score.scope, score.score) == ("delivery", 725)
    assert scan.summary.delivery_scores
    grades = {(s.scope, s.score) for s in scan.summary.delivery_scores.values()}
    assert grades == {("provider", 400), ("delivery", 725)}


def _txt(owner: str, value: str) -> dict[str, object]:
    return {
        "name": f"_dmarc.{owner}",
        "rrtype": "TXT",
        "source": "lab",
        "observed_at": _TIME,
        "values": [value],
    }


@pytest.mark.parametrize("inherited", [False, True])
def test_dmarc_factor_links_to_selected_publisher(tmp_path: Path, *, inherited: bool) -> None:
    """A positive ancestor or a closer unrelated TXT answer cannot take policy credit."""
    if inherited:
        author = f"news.{_DOMAIN}"
        records = [_txt(author, "other"), _txt(_DOMAIN, "v=DMARC1; p=reject; psd=n")]
        expected = _DOMAIN
    else:
        author = f"sub.{_DOMAIN}"
        records = [_txt(author, "v=DMARC1; p=reject"), _txt(_DOMAIN, "v=DMARC1; p=none")]
        expected = author
    scan = _import(tmp_path, domain=author, dns=records)
    score = scan.summary.quscore
    assert isinstance(score, EmailScore)
    (factor,) = score.factors
    assert factor.points == 150
    evidence = next(row for row in scan.evidence if row.id == factor.source)
    assert evidence.dns
    assert evidence.dns.name == f"_dmarc.{expected}"
