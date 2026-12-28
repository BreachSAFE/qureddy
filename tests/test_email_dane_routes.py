# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Check every applicable SMTP TLSA answer, even when another row anchors the grade."""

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


def _capture(tmp_path: Path, *, extra: str | None = None, reverse: bool = False) -> ScanResult:
    """Add a second saved route to the single-MX profile without running a resolver."""
    profile = json.loads(_PROFILE.read_bytes())
    rows = profile["dns"]
    mx = next(row for row in rows if row["rrtype"] == "MX")
    tlsa = next(row for row in rows if row["rrtype"] == "TLSA")
    mx["values"].append("20 backup.qureddy.test.")
    rows.append({**tlsa, "name": "_25._tcp.backup.qureddy.test"})
    if extra:
        rows.append({**tlsa, "name": extra, "dnssec": "bogus"})
    if reverse:
        rows.reverse()
    path = tmp_path / "report.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return import_email(None, path)


def _credit(result: ScanResult) -> str:
    findings = [f for f in result.findings if f.rule_id == "email.dane"]
    (factor,) = policy_factors(result.evidence, findings)
    assert factor.points == 125
    assert factor.source is not None
    return factor.source


@pytest.mark.parametrize(
    "change",
    [
        {"dnssec": "insecure"},
        {"dnssec": "indeterminate"},
        {"dnssec": "bogus"},
        {"status": "error", "dnssec": "indeterminate"},
        {"status": "nodata"},
        {"status": "nxdomain"},
    ],
)
def test_second_route_must_still_support_the_grade(tmp_path: Path, change: dict[str, str]) -> None:
    result = _capture(tmp_path)
    selected = _credit(result)
    data = result.model_dump(mode="json")
    (other,) = [
        item["dns"]
        for item in data["evidence"]
        if item["evidence_type"] == "dns.tlsa" and item["id"] != selected
    ]
    change_dns_response(other, change)
    with pytest.raises(ValidationError, match="email score differs from its linked evidence"):
        ScanResult.model_validate(data)


@pytest.mark.parametrize("extra", [None, "_25._tcp.unrelated.test", "_443._tcp.mx.qureddy.test"])
def test_only_applicable_routes_support_publication(tmp_path: Path, extra: str | None) -> None:
    result = _capture(tmp_path, extra=extra)
    (dane,) = [f for f in result.findings if f.rule_id == "email.dane"]
    assert len(dane.evidence_ids) == 3
    assert _credit(result) == _credit(_capture(tmp_path, extra=extra, reverse=True))
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    if extra:
        (other,) = [row for row in result.evidence if row.dns and row.dns.name == extra]
        assert other.id not in dane.evidence_ids
