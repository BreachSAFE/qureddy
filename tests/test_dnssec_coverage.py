# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A saved DNS response can report security status without proving local validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.core.coverage import CoverageState
from qureddy.core.email import EmailReceipt
from qureddy.scanners.email.coverage import email_coverage

_EMAIL = Path(__file__).parent / "fixtures/email"
_PROFILE = _EMAIL / "profiles/qureddy.test.json"


def _assert_separate_coverage(
    receipt: EmailReceipt, state: CoverageState, *, resolved: bool = False
) -> None:
    rows = tuple(email_coverage(receipt, resolved=resolved))
    collector = "DNS" if resolved else "import"
    assert rows[0].collector == collector
    assert rows[0].state == state
    validation = [row for row in rows if row.collector == "DNSSEC"]
    assert len(validation) == 1
    row = validation[0]
    assert row.scope == "Local chain validation"
    assert row.state == CoverageState.NOT_RUN
    assert row.reason
    assert "no local validation" in row.reason.lower()


def test_reported_secure_snapshot_has_one_local_validation_receipt() -> None:
    receipt = EmailReceipt.model_validate_json(_PROFILE.read_bytes())
    assert len(receipt.dns) > 1
    assert all(row.status == "answer" and row.dnssec == "secure" for row in receipt.dns)
    _assert_separate_coverage(receipt, CoverageState.COMPLETE)


@pytest.mark.parametrize(
    ("status", "dnssec", "expected"),
    [
        ("nodata", "secure", CoverageState.COMPLETE),
        ("nxdomain", "secure", CoverageState.COMPLETE),
        ("answer", "bogus", CoverageState.FAILED),
        ("error", "indeterminate", CoverageState.FAILED),
    ],
)
def test_dns_response_states_are_independent_of_validation(
    status: str, dnssec: str, expected: CoverageState
) -> None:
    # The saved profile has only positive answers. Vary its first response for these cases.
    data = json.loads(_PROFILE.read_bytes())
    row = data["dns"][0]
    row.update(status=status, dnssec=dnssec)
    if status != "answer":
        row.pop("values")
    receipt = EmailReceipt.model_validate({"domain": data["domain"], "dns": [row]})
    _assert_separate_coverage(receipt, expected)


def test_partial_dns_response_does_not_imply_partial_validation() -> None:
    data = json.loads(_PROFILE.read_bytes())
    data["dns"][0].update(status="error", dnssec="indeterminate", values=[])
    _assert_separate_coverage(
        EmailReceipt.model_validate(data), CoverageState.PARTIAL, resolved=True
    )


def test_source_label_cannot_establish_local_validation() -> None:
    data = json.loads(_PROFILE.read_bytes())
    for item in data["dns"]:
        item["source"] = "local-dnssec-validator"
    _assert_separate_coverage(EmailReceipt.model_validate(data), CoverageState.COMPLETE)


def test_missing_dnssec_does_not_imply_a_check() -> None:
    data = json.loads(_PROFILE.read_bytes())
    for item in data["dns"]:
        item.pop("dnssec")
    receipt = EmailReceipt.model_validate(data)
    assert all(row.dnssec == "indeterminate" for row in receipt.dns)
    _assert_separate_coverage(receipt, CoverageState.COMPLETE, resolved=True)


def test_saved_delivery_without_dns_has_no_dnssec_receipt() -> None:
    receipt = EmailReceipt.model_validate_json((_EMAIL / "delivery.json").read_bytes())
    assert not receipt.dns
    assert all(row.collector != "DNSSEC" for row in email_coverage(receipt))
