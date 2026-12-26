# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Receiver verdicts, delivery policy and actual transport are independent."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from qureddy.core.email_policy import MailRoute
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"
_TIME = "2026-12-24T14:00:00Z"


def test_advertised_policy_without_a_message(tmp_path: Path) -> None:
    data = json.loads(_RECEIPT.read_bytes())
    local = data["local"]
    del local["dkim"], local["transport"]
    local.update(
        author_domain="qureddy.test",
        route={
            "recipient_domain": "qureddy.test",
            "observed_at": _TIME,
            "mx": "mx.qureddy.test",
            "sts_id": "abc",
            "dnssec": "insecure",
        },
    )
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data))
    scan = import_email("qureddy.test", path)
    coverage = {r.scope: r.state.value for r in scan.coverage}
    assert coverage["DKIM"] == coverage["SMTP session"] == "not_run"
    assert coverage["MTA-STS policy"] == coverage["DANE association"] == "partial"
    assert assert_email_score(scan, "policy", "graded").score == 475
    assert scan.summary.nist_levels is None
    assert "unsigned" not in scan.findings[0].description.lower()


def test_receiver_and_requested_policy_are_independent(tmp_path: Path) -> None:
    data = json.loads(_RECEIPT.read_bytes())
    data["local"]["policy"].update(
        authserv_id="mx.example",
        observed_at=_TIME,
        receiver_dmarc="fail",
        receiver_spf="pass",
        spf_identity="helo",
        spf_domain="relay.test",
        receiver_disposition="none",
    )
    path = tmp_path / "receiver.json"
    path.write_text(json.dumps(data))
    scan = import_email("qureddy.test", path)
    text = scan.findings[-1].description
    assert "SPF pass" in text
    assert "DMARC fail" in text
    assert "disposition none" in text
    receiver = {
        r.scope: (r.state.value, r.reason) for r in scan.coverage if r.scope.startswith("Receiver")
    }
    assert receiver == {
        "Receiver SPF": ("complete", "pass"),
        "Receiver DMARC": ("complete", "fail"),
    }


@pytest.mark.parametrize("bad", ["authserv_id", "observed_at", "spf_domain", "spf_identity"])
def test_unattributed_result(tmp_path: Path, bad: str) -> None:
    data = json.loads(_RECEIPT.read_bytes())
    policy = data["local"]["policy"]
    policy.update(
        authserv_id="mx.example",
        observed_at=_TIME,
        receiver_spf="pass",
        spf_domain="qureddy.test",
        spf_identity="mailfrom",
    )
    del policy[bad]
    path = tmp_path / "receiver.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValidationError):
        import_email("qureddy.test", path)


@pytest.mark.parametrize(
    "invalid",
    [
        {"sts_id": "only", "sts_mode": "enforce"},
        {"sts_fetch": "validated", "sts_mode": "testing"},
        {"sts_fetch": "failed", "sts_mx_match": True},
        {"tlsa": "match", "dnssec": "insecure"},
    ],
)
def test_route_scope(invalid: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        MailRoute.model_validate(
            {
                "recipient_domain": "qureddy.test",
                "observed_at": _TIME,
                "mx": "mx.qureddy.test",
                **invalid,
            }
        )
