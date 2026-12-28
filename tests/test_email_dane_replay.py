# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DANE publication credit cannot survive incompatible DNSSEC evidence on replay."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from qureddy.core.email_policy_score import policy_factors
from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email
from tests._email_score import change_dns_response

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"


def _points(result: ScanResult) -> list[int]:
    dane = [f for f in result.findings if f.rule_id == "email.dane"]
    return [part.points for part in policy_factors(result.evidence, dane)]


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        ("MX", {"dnssec": "bogus"}),
        ("MX", {"dnssec": "insecure"}),
        ("MX", {"dnssec": "indeterminate"}),
        ("MX", {"status": "nxdomain"}),
        ("MX", {"status": "error", "dnssec": "indeterminate"}),
        ("TLSA", {"dnssec": "insecure"}),
        ("TLSA", {"dnssec": "indeterminate"}),
    ],
)
def test_replay_rejects_stale_dane_credit(kind: str, change: dict[str, str]) -> None:
    original = import_email(None, _PROFILE)
    assert _points(original) == [125]
    data = original.model_dump(mode="json")
    (record,) = [
        row["dns"] for row in data["evidence"] if row.get("dns") and row["dns"]["rrtype"] == kind
    ]
    change_dns_response(record, change)
    with pytest.raises(ValidationError, match="email score differs from its linked evidence"):
        ScanResult.model_validate(data)


@pytest.mark.parametrize("mode", ["explicit", "implicit", "insecure"])
def test_legitimate_publication_replays_unchanged(tmp_path: Path, mode: str) -> None:
    """Only confirmed MX NODATA permits the implicit SMTP route (RFC 7672 §2.2.2)."""
    data = json.loads(_PROFILE.read_bytes())
    mx = next(row for row in data["dns"] if row["rrtype"] == "MX")
    tlsa = next(row for row in data["dns"] if row["rrtype"] == "TLSA")
    if mode == "implicit":
        mx.update(status="nodata", values=[])
        tlsa["name"] = "_25._tcp.qureddy.test"
    if mode == "insecure":
        tlsa["dnssec"] = "insecure"
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = import_email(None, path)
    assert _points(result) == ([0] if mode == "insecure" else [125])
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
